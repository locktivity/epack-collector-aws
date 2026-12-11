package collector

import (
	"slices"

	"github.com/locktivity/epack/componentsdk/collectortest"
)

// kitOmissions are the fields AWS leaves out, or sends as null, to mean a
// value, which the collector reads as that value. The fields every answer
// must hold are in requiredFields in internal/aws.
func kitOmissions() []collectortest.Omission {
	return slices.Concat(kitOmissionsCompute, kitOmissionsIdentity, kitOmissionsStorage, kitOmissionsNetwork, kitOmissionsFindings)
}

// kitPopulations are the lists whose emptiness means there are none, so the
// values over them may drop to 0 without a gap.
func kitPopulations() []collectortest.Population {
	return slices.Concat(kitPopulationsCompute, kitPopulationsIdentity, kitPopulationsStorage, kitPopulationsNetwork, kitPopulationsFindings)
}
