#pragma once

#include <nlohmann/json.hpp>

namespace ranger {

// ServiceDefUtil's resource definitions for a DATAMASK or ROWFILTER repository.
nlohmann::json transformServiceDef(const nlohmann::json& base, int policyType);

// The corresponding RangerDefaultDataMaskPolicyItemEvaluator / RowFilter evaluator
// copies these values into RangerAccessResult.additionalInfo on a match.
struct TransformObligation {
    nlohmann::json additionalInfo;
    bool usesJavaScript = false;
};

TransformObligation compileTransformObligation(const nlohmann::json& item, int policyType);

} // namespace ranger
