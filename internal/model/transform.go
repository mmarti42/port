package model

const (
	DataMask  = 1
	RowFilter = 2
)

// TransformDef is the dataMaskDef or rowFilterDef section of RangerServiceDef.
type TransformDef struct {
	Resources   []ResourceDef   `json:"resources"`
	AccessTypes []AccessTypeDef `json:"accessTypes"`
	MaskTypes   []struct {
		Name        string `json:"name"`
		Transformer string `json:"transformer"`
	} `json:"maskTypes"`
}

type DataMaskInfo struct {
	DataMaskType  *string `json:"dataMaskType"`
	ConditionExpr *string `json:"conditionExpr"`
	ValueExpr     *string `json:"valueExpr"`
}
type RowFilterInfo struct {
	FilterExpr *string `json:"filterExpr"`
}
type TransformItem struct {
	PolicyItem
	DataMaskInfo  *DataMaskInfo  `json:"dataMaskInfo"`
	RowFilterInfo *RowFilterInfo `json:"rowFilterInfo"`
}

// TransformResult preserves null expressions and the deciding policy's version.
type TransformResult struct {
	AccessResult
	MaskType      *string `json:"maskType"`
	MaskCondition *string `json:"maskCondition"`
	MaskValue     *string `json:"maskedValue"`
	FilterExpr    *string `json:"filterExpr"`
}
