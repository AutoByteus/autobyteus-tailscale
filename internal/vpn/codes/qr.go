package codes

import (
	"strings"

	"rsc.io/qr"
)

// DrawQR draws a text as a QR code: one string per row, "1" for a dark module and "0" for a light one, without the
// white margin around it.
func DrawQR(text string) ([]string, error) {
	code, err := qr.Encode(text, qr.M)
	if err != nil {
		return nil, err
	}
	rows := make([]string, code.Size)
	for y := range rows {
		var row strings.Builder
		for x := range code.Size {
			if code.Black(x, y) {
				row.WriteByte('1')
			} else {
				row.WriteByte('0')
			}
		}
		rows[y] = row.String()
	}
	return rows, nil
}
