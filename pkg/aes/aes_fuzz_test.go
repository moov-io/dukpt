// Copyright 2020 The Moov Authors
// Use of this source code is governed by an Apache License
// license that can be found in the LICENSE file.

package aes

import (
	"bytes"
	"testing"

	"github.com/moov-io/dukpt/pkg"
	"github.com/stretchr/testify/require"
)

func FuzzDeriveAndEncryptData(f *testing.F) {
	bdk := pkg.HexDecode("FEDCBA9876543210F1F1F1F1F1F1F1F1")
	for _, item := range InitialSequence {
		f.Add(bdk, pkg.HexDecode(item.Ksn), []byte{}, "4012345678909D987", true)
	}
	f.Add(bdk, []byte{}, []byte{1}, "", false)
	f.Add([]byte{}, pkg.HexDecode("123456789012345600000001"), []byte{}, "x", false)

	f.Fuzz(func(t *testing.T, bdk, ksn, iv []byte, data string, request bool) {
		originalBdk := bytes.Clone(bdk)
		originalKsn := bytes.Clone(ksn)

		ik, err := DerivationOfInitialKey(bdk, ksn)
		require.Equal(t, originalBdk, bdk)
		require.Equal(t, originalKsn, ksn)
		if err != nil {
			return
		}
		require.Len(t, ik, len(bdk))

		key, err := DeriveCurrentTransactionKey(ik, ksn)
		if err != nil {
			return
		}
		require.Len(t, key, len(ik))

		action := pkg.ActionResponse
		if request {
			action = pkg.ActionRequest
		}
		keyType := map[int]string{16: KeyAES128Type, 24: KeyAES192Type, 32: KeyAES256Type}[len(key)]
		ciphertext, err := EncryptData(key, ksn, iv, data, keyType, action)
		if err != nil {
			return
		}
		plain, err := DecryptData(key, ksn, ciphertext, iv, keyType, action)
		require.NoError(t, err)
		require.True(t, len(plain) >= len(data))
		require.Equal(t, data, plain[:len(data)])
	})
}
