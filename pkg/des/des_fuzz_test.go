// Copyright 2020 The Moov Authors
// Use of this source code is governed by an Apache License
// license that can be found in the LICENSE file.

package des

import (
	"bytes"
	"strings"
	"testing"

	"github.com/moov-io/dukpt/pkg"
	"github.com/stretchr/testify/require"
)

func FuzzDeriveKeys(f *testing.F) {
	bdk := pkg.HexDecode("0123456789ABCDEFFEDCBA9876543210")
	for _, item := range InitialSequence {
		f.Add(bdk, item.Ksn)
	}
	f.Add(bdk, []byte{})
	f.Add(bdk, []byte{0x01})
	f.Add([]byte{}, pkg.HexDecode("FFFF9876543210E00001"))

	f.Fuzz(func(t *testing.T, bdk, ksn []byte) {
		originalBdk := bytes.Clone(bdk)
		originalKsn := bytes.Clone(ksn)

		ik, err := DerivationOfInitialKey(bdk, ksn)
		require.Equal(t, originalBdk, bdk)
		require.Equal(t, originalKsn, ksn)
		if len(bdk) != keyLen {
			require.Error(t, err)
			return
		}
		require.NoError(t, err)
		require.Len(t, ik, keyLen)

		again, err := DerivationOfInitialKey(bdk, ksn)
		require.NoError(t, err)
		require.Equal(t, ik, again)

		key, err := DeriveCurrentTransactionKey(ik, ksn)
		require.NoError(t, err)
		require.Len(t, key, keyLen)
		require.Equal(t, originalKsn, ksn)
	})
}

func FuzzCryptoRoundTrip(f *testing.F) {
	for _, item := range InitialSequence {
		f.Add(item.CurrentKey, []byte("00000000"), "4012345678909D987", true)
	}
	f.Add(item0Key(), []byte{}, "", false)
	f.Add(item0Key(), []byte{1, 2, 3}, "1234567890", false)

	f.Fuzz(func(t *testing.T, key, iv []byte, data string, request bool) {
		if len(key) != keyLen {
			return
		}
		action := pkg.ActionResponse
		if request {
			action = pkg.ActionRequest
		}
		originalKey := bytes.Clone(key)
		originalIv := bytes.Clone(iv)

		ciphertext, err := EncryptData(key, iv, data, action)
		require.NoError(t, err)
		require.Equal(t, 0, len(ciphertext)%desBlockLen)

		plain, err := DecryptData(key, ciphertext, iv, action)
		require.NoError(t, err)
		require.Equal(t, data, plain[:len(data)])
		require.Equal(t, bytes.Repeat([]byte{0}, len(plain)-len(data)), []byte(plain[len(data):]))

		mac, err := GenerateMac(key, data, action)
		require.NoError(t, err)
		require.Len(t, mac, desBlockLen)

		require.Equal(t, originalKey, key)
		require.Equal(t, originalIv, iv)
	})
}

func FuzzPinRoundTrip(f *testing.F) {
	f.Add(item0Key(), "1234", "4111111111111111", "ISO-0")
	f.Add(item0Key(), "123456", "4111111111111111", "ISO-3")
	f.Add(item0Key(), "12345", "", "ECI2")
	f.Add(item0Key(), "", "", "")
	f.Add(item0Key(), "12", "abc", "nope")

	f.Fuzz(func(t *testing.T, key []byte, pin, pan, format string) {
		if len(key) != keyLen {
			return
		}
		ciphertext, err := EncryptPin(key, pin, pan, format)
		if err != nil {
			return
		}
		got, err := DecryptPin(key, ciphertext, pan, format)
		require.NoError(t, err)
		if strings.EqualFold(format, "ECI2") {
			want := pin
			if len(want) > 4 {
				want = want[:4]
			}
			require.Equal(t, want, got)
			return
		}
		require.Equal(t, pin, got)
	})
}

func item0Key() []byte {
	return InitialSequence[0].CurrentKey
}
