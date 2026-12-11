package aws

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"maps"
	"strings"

	awsmiddleware "github.com/aws/aws-sdk-go-v2/aws/middleware"
	"github.com/aws/smithy-go"
	"github.com/aws/smithy-go/middleware"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

// requiredFields maps an operation to the fields its successful answers must
// hold, so a value the collector takes from one is never read from a
// default. Each field is a pattern as the collectortest field-faults check
// reports it: a JSON pointer with "*" for each array index, or for an XML
// answer the path of element names from the root, such as
// "/DescribeVpcsResponse/vpcSet/item/isDefault". A field must be present,
// and not null, in every object its parent pattern matches. A parent the
// answer does not hold leaves the field unchecked, so an empty list passes.
// A field AWS leaves out to mean a value is not here; the collector reads
// its absence as that value.
var requiredFields = mergeFields(
	requiredCompute,
	requiredIdentity,
	requiredStorage,
	requiredNetwork,
	requiredFindings,
)

func mergeFields(groups ...map[string][]string) map[string][]string {
	out := map[string][]string{}
	for _, g := range groups {
		for op, fields := range g {
			if _, ok := out[op]; ok {
				panic("two groups of required fields list " + op)
			}
			out[op] = fields
		}
	}
	return out
}

// RequiredFields returns a copy of requiredFields, for tests.
func RequiredFields() map[string][]string { return maps.Clone(requiredFields) }

// missingField returns the first of fields that body does not hold, or "".
// body that is neither JSON nor XML holds every field: the SDK's own
// deserializer reports it.
func missingField(body []byte, fields []string) string {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return ""
	}
	if trimmed[0] == '{' || trimmed[0] == '[' {
		var doc any
		if json.Unmarshal(trimmed, &doc) != nil {
			return ""
		}
		for _, f := range fields {
			if !jsonHolds(doc, splitPattern(f)) {
				return f
			}
		}
		return ""
	}
	root, err := parseXMLTree(trimmed)
	if err != nil {
		return ""
	}
	for _, f := range fields {
		if !xmlHolds(root, splitPattern(f)) {
			return f
		}
	}
	return ""
}

func splitPattern(p string) []string {
	return strings.Split(strings.TrimPrefix(p, "/"), "/")
}

// jsonHolds reports whether every object the pattern's parent matches has
// its last key, not null.
func jsonHolds(doc any, segs []string) bool {
	if len(segs) == 1 {
		obj, ok := doc.(map[string]any)
		if !ok {
			return true
		}
		v, ok := obj[segs[0]]
		return ok && v != nil
	}
	switch node := doc.(type) {
	case []any:
		if segs[0] != "*" {
			return true
		}
		for _, item := range node {
			if !jsonHolds(item, segs[1:]) {
				return false
			}
		}
		return true
	case map[string]any:
		child, ok := node[segs[0]]
		if !ok || child == nil {
			return true
		}
		return jsonHolds(child, segs[1:])
	}
	return true
}

type xmlNode struct {
	name     string
	children []*xmlNode
}

func parseXMLTree(body []byte) (*xmlNode, error) {
	dec := xml.NewDecoder(bytes.NewReader(body))
	doc := &xmlNode{}
	stack := []*xmlNode{doc}
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return doc, nil
		}
		if err != nil {
			return nil, err
		}
		switch t := tok.(type) {
		case xml.StartElement:
			n := &xmlNode{name: t.Name.Local}
			parent := stack[len(stack)-1]
			parent.children = append(parent.children, n)
			stack = append(stack, n)
		case xml.EndElement:
			if len(stack) > 1 {
				stack = stack[:len(stack)-1]
			}
		}
	}
}

// xmlHolds reports whether every element the pattern's parent matches has a
// child element with the pattern's last name.
func xmlHolds(node *xmlNode, segs []string) bool {
	if len(segs) == 1 {
		for _, c := range node.children {
			if c.name == segs[0] {
				return true
			}
		}
		return false
	}
	for _, c := range node.children {
		if c.name == segs[0] && !xmlHolds(c, segs[1:]) {
			return false
		}
	}
	return true
}

// requireFieldsMiddleware fails a successful answer that lacks a field
// requiredFields lists for its operation, as a response the SDK could not
// read, so the values it feeds are left out with a gap that names the call.
type requireFieldsMiddleware struct{}

func (requireFieldsMiddleware) ID() string { return "EpackRequireFields" }

func (requireFieldsMiddleware) HandleDeserialize(ctx context.Context, in middleware.DeserializeInput, next middleware.DeserializeHandler) (middleware.DeserializeOutput, middleware.Metadata, error) {
	out, metadata, err := next.HandleDeserialize(ctx, in)
	if err != nil {
		return out, metadata, err
	}
	op := OperationName(awsmiddleware.GetServiceID(ctx), awsmiddleware.GetOperationName(ctx))
	fields, ok := requiredFields[op]
	if !ok {
		return out, metadata, nil
	}
	resp, ok := out.RawResponse.(*smithyhttp.Response)
	if !ok || resp.StatusCode < 200 || resp.StatusCode >= 300 || resp.Body == nil {
		return out, metadata, nil
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		return out, metadata, err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if f := missingField(body, fields); f != "" {
		// The path is spaced out so it reads as words: the kit takes a long
		// unbroken run of letters in an error for a secret and redacts it.
		return out, metadata, &smithy.DeserializationError{Err: fmt.Errorf("the response has no %s", strings.Join(splitPattern(f), " / "))}
	}
	return out, metadata, nil
}

func addRequireFields(stack *middleware.Stack) error {
	if _, ok := stack.Deserialize.Get("OperationDeserializer"); !ok {
		return nil
	}
	return stack.Deserialize.Insert(requireFieldsMiddleware{}, "OperationDeserializer", middleware.After)
}
