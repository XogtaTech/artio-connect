// SPDX-License-Identifier: Apache-2.0

package connectv2_test

import (
	"context"
	"fmt"
	"io"
	"sync"

	connect "github.com/xogtatech/artio-connect"
	"github.com/xogtatech/artio-connect/connectv2"
	"github.com/xogtatech/artio-connect/connectv2/memory"
)

// A platform plans a read, runs its splits in parallel, and gets exactly
// the columns and rows it asked for — whatever the connector pushed down.
func ExamplePrepare() {
	schema := connectv2.Schema{Columns: []connectv2.Column{
		{Name: "id", Type: connectv2.Int64, NotNull: true},
		{Name: "region", Type: connectv2.String},
		{Name: "amount", Type: connectv2.Decimal(10, 2)},
	}}
	var rows [][]connectv2.Value
	for i, region := range []string{"eu", "us", "eu", "apac", "eu", "us"} {
		rows = append(rows, []connectv2.Value{
			connectv2.Int64Value(int64(i + 1)),
			connectv2.StringValue(region),
			connectv2.DecimalValue(fmt.Sprintf("%d.50", (i+1)*100)),
		})
	}
	reg := memory.New("orders", map[string]memory.Table{"orders": {Schema: schema, Rows: rows}})

	ctx := context.Background()
	read, err := connectv2.Prepare(ctx, reg,
		connect.Config{Kind: "orders", Location: "orders", Options: map[string]string{"splits": "3"}},
		connectv2.ReadRequest{
			Columns: []string{"id", "amount"},
			Filter: []connectv2.Expr{
				connectv2.Eq("region", connectv2.StringValue("eu")),
				connectv2.Or(connectv2.Gt("amount", connectv2.DecimalValue("200")), connectv2.Eq("id", connectv2.Int64Value(1))),
			},
		})
	if err != nil {
		panic(err)
	}
	fmt.Println("splits:", len(read.Plan.Splits), "applied by the connector:", read.Plan.Applied)

	var mu sync.Mutex
	got := map[int64]string{}
	var wg sync.WaitGroup
	for i := range read.Plan.Splits {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			src, err := read.Open(ctx, i, nil)
			if err != nil {
				panic(err)
			}
			defer src.Close()
			for {
				b, err := src.NextBatch(1024)
				if err == io.EOF {
					return
				}
				if err != nil {
					panic(err)
				}
				mu.Lock()
				for r := 0; r < b.Rows; r++ {
					// amount is DECIMAL(10,2): an unscaled int64.
					got[b.Columns[0].Ints[r]] = connectv2.DecimalText(b.Columns[1].Ints[r], 2)
				}
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	for id := int64(1); id <= 6; id++ {
		if amount, ok := got[id]; ok {
			fmt.Println(id, amount)
		}
	}
	// Output:
	// splits: 3 applied by the connector: [true false]
	// 1 100.50
	// 3 300.50
	// 5 500.50
}

// A v2 connector registered once is readable by a v1 platform as text.
func ExampleToV1() {
	schema := connectv2.Schema{Columns: []connectv2.Column{
		{Name: "at", Type: connectv2.TimestampTZ}, {Name: "ok", Type: connectv2.Bool}}}
	at, _ := connectv2.ParseText("2026-09-11T14:30:05+01:00", connectv2.TimestampTZ)
	reg := connectv2.ToV1(memory.New("events", map[string]memory.Table{
		"e": {Schema: schema, Rows: [][]connectv2.Value{{at, {}}}},
	}))
	src, _ := reg.Open(context.Background(), connect.Config{Kind: "events", Location: "e"})
	defer src.Close()
	values, present, _ := src.Next()
	fmt.Println(src.Columns(), values, present)
	// Output:
	// [at ok] [2026-09-11T14:30:05+01:00 ] [true false]
}
