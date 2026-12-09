// Copyright 2020 The Moov Authors
// Use of this source code is governed by an Apache License
// license that can be found in the LICENSE file.

package pkg

import (
	"bytes"
	"testing"

	"github.com/stretchr/testify/require"
)

func FuzzHexRoundTrip(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte{0xFF, 0xFF, 0x98, 0x76, 0x54, 0x32, 0x10, 0xE0, 0x00, 0x01})
	f.Add(HexDecode("123456789012345600000001"))

	f.Fuzz(func(t *testing.T, data []byte) {
		encoded := HexEncode(data)
		require.Len(t, encoded, 2*len(data))
		if len(data) == 0 {
			require.Nil(t, HexDecode(encoded))
			return
		}
		require.Equal(t, data, HexDecode(encoded))
	})
}

func FuzzHexDecode(f *testing.F) {
	f.Add("")
	f.Add("FFFF9876543210E00001")
	f.Add("abc")
	f.Add("zz")

	f.Fuzz(func(t *testing.T, s string) {
		out := HexDecode(s)
		if out != nil {
			require.Len(t, out, len(s)/2)
			require.Equal(t, len(s)%2, 0)
		}
	})
}

func FuzzGenerateNextKsn(f *testing.F) {
	f.Add(HexDecode("123456789012345600000001"))
	f.Add(HexDecode("1234567890123456ffff0000"))
	f.Add(HexDecode("FFFF9876543210E00001"))
	f.Add(HexDecode("FFFF9876543210E00002"))
	f.Add(HexDecode("FFFF9876543210FFFFFF"))
	f.Add([]byte{})
	f.Add([]byte{0x01, 0x02})
	f.Add([]byte{0x00, 0x00, 0x00})

	f.Fuzz(func(t *testing.T, ksn []byte) {
		original := bytes.Clone(ksn)

		_ = GetAesTcFromKsn(ksn)
		_ = GetDesTcFromKsn(ksn)
		_ = IsValidAesKsn(ksn)

		nextAes, err := GenerateNextAesKsn(ksn)
		require.Equal(t, original, ksn, "AES generator modified its input")
		if err == nil {
			require.Len(t, nextAes, 12)
			require.Equal(t, ksn[:8], nextAes[:8])
			require.Greater(t, GetAesTcFromKsn(nextAes), GetAesTcFromKsn(ksn))
			require.True(t, IsValidAesKsn(nextAes))
		}

		nextDes, err := GenerateNextDesKsn(ksn)
		require.Equal(t, original, ksn, "DES generator modified its input")
		if err == nil {
			require.Len(t, nextDes, len(ksn))
			require.Greater(t, GetDesTcFromKsn(nextDes), GetDesTcFromKsn(ksn))
			require.Equal(t, ksn[:len(ksn)-3], nextDes[:len(ksn)-3])
		}
	})
}
