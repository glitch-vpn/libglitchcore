//go:build !no_xray

package xraydialer

import (
	"reflect"
	"sync"
	_ "unsafe" // for go:linkname

	"github.com/xtls/xray-core/common/serial"
	"github.com/xtls/xray-core/transport/internet"
	"github.com/xtls/xray-core/transport/internet/finalmask/sudoku"
)

// sudokuTables is where Xray keeps the tables of every sudoku mask that has
// dialed, over a megabyte for each password, for as long as the process runs. A
// connection holds its own; one that finds none here builds them again.
//
//go:linkname sudokuTables github.com/xtls/xray-core/transport/internet/finalmask/sudoku.tableSetCache
var sudokuTables sync.Map

// sudokuUsers counts the streams of open instances by their sudoku password.
var (
	sudokuUsersMu sync.Mutex
	sudokuUsers   = map[string]int{}
)

func useSudokuTables(stream *internet.StreamConfig) (passwords []string, err error) {
	for _, masks := range [][]*serial.TypedMessage{stream.Tcpmasks, stream.Udpmasks} {
		for _, typed := range masks {
			mask, err := typed.GetInstance()
			if err != nil {
				return nil, err
			}
			if mask, ok := mask.(*sudoku.Config); ok {
				passwords = append(passwords, mask.GetPassword())
			}
		}
	}
	sudokuUsersMu.Lock()
	defer sudokuUsersMu.Unlock()
	for _, password := range passwords {
		sudokuUsers[password]++
	}
	return passwords, nil
}

func leaveSudokuTables(passwords []string) {
	sudokuUsersMu.Lock()
	defer sudokuUsersMu.Unlock()
	for _, password := range passwords {
		if sudokuUsers[password]--; sudokuUsers[password] == 0 {
			delete(sudokuUsers, password)
		}
	}
}

// dropUnusedSudokuTables keeps those of the instances still open: a running
// session whose tables went would build a copy for every connection.
func dropUnusedSudokuTables() {
	sudokuUsersMu.Lock()
	defer sudokuUsersMu.Unlock()
	sudokuTables.Range(func(key, _ any) bool {
		if sudokuUsers[reflect.ValueOf(key).FieldByName("password").String()] == 0 {
			sudokuTables.Delete(key)
		}
		return true
	})
}
