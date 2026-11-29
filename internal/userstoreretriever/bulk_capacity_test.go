package userstoreretriever

import (
	"encoding/csv"
	"os"
	"strconv"
	"testing"
)

// BulkCapacityOracle checks these same rows with the actual JDK HashMap.putAll.
func TestFirstPutAllCapacity(t *testing.T) {
	f, err := os.Open("../../testdata/greenplum/userstore/file-bulk-capacity.tsv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	reader := csv.NewReader(f)
	reader.Comma = '\t'
	reader.FieldsPerRecord = 2
	rows, err := reader.ReadAll()
	if err != nil || len(rows) != 22 {
		t.Fatalf("expected 22 capacity rows, got %d: %v", len(rows), err)
	}
	for _, row := range rows {
		size, sizeErr := strconv.Atoi(row[0])
		capacity, capacityErr := strconv.Atoi(row[1])
		if sizeErr != nil || capacityErr != nil {
			t.Fatalf("invalid capacity row %q", row)
		}
		if got := firstPutAllCapacity(size); got != capacity {
			t.Errorf("HashMap.putAll(%d) capacity %d, JDK %d", size, got, capacity)
		}
	}
}
