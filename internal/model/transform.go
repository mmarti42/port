package model

import "encoding/json"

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

// RangerDataMaskPolicyItem initializes dataMaskInfo in its no-arg constructor.
// Gson preserves that default on omission and clears it on an explicit null.
type DataMaskItems []TransformItem

func (items *DataMaskItems) UnmarshalJSON(data []byte) error {
	var rows []json.RawMessage
	if err := json.Unmarshal(data, &rows); err != nil {
		return err
	}
	if rows == nil {
		*items = nil
		return nil
	}
	decoded := make(DataMaskItems, len(rows))
	for i, row := range rows {
		if string(row) == "null" {
			continue
		}
		decoded[i].DataMaskInfo = &DataMaskInfo{}
		if err := json.Unmarshal(row, &decoded[i]); err != nil {
			return err
		}
	}
	*items = decoded
	return nil
}

// TransformResult preserves null expressions and the deciding policy's version.
type TransformResult struct {
	AccessResult
	MaskType      *string `json:"maskType"`
	MaskCondition *string `json:"maskCondition"`
	MaskValue     *string `json:"maskedValue"`
	FilterExpr    *string `json:"filterExpr"`
}
