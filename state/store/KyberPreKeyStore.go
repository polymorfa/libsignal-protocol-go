package store

import (
	"context"

	"github.com/polymorfa/libsignal-protocol-go/state/record"
)

type KyberPreKey interface {
	LoadKyberPreKey(ctx context.Context, kyberPreKeyID uint32) (*record.KyberPreKey, error)
	MarkKyberPreKeyUsed(ctx context.Context, kyberPreKeyID uint32) error
}
