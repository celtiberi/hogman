package updater

import (
	"crypto/ed25519"
	"crypto/mldsa"

	"github.com/celtiberi/hogman/core/join/internal/releasesig"
)

// ReleaseSigContext is the FIPS 204 domain-separation context string for
// celtiberi/hogman client release manifests.
const ReleaseSigContext = releasesig.ReleaseSigContext

// testKeyringsFn is an unexported test-only hook set exclusively by *_test.go
// inside package updater so Run() tests can exercise full dual-signature
// verification with ephemeral keys without holding production private keys.
var testKeyringsFn func() ([]ed25519.PublicKey, []*mldsa.PublicKey, error)

func UsingE2ETestKeys() bool { return releasesig.UsingE2ETestKeys() }

func ParseEd25519PubKeysPEM(data []byte) ([]ed25519.PublicKey, error) {
	return releasesig.ParseEd25519PubKeysPEM(data)
}

func ParseMLDSA87PubKeysPEM(data []byte) ([]*mldsa.PublicKey, error) {
	return releasesig.ParseMLDSA87PubKeysPEM(data)
}

func SignDualManifest(manifest []byte, edPriv ed25519.PrivateKey, pqPriv *mldsa.PrivateKey, ctx string) (edSig, pqEnvelope []byte, err error) {
	return releasesig.SignDualManifest(manifest, edPriv, pqPriv, ctx)
}

func VerifyDualManifestSignature(manifest, edSig, pqEnvelope []byte, edKeys []ed25519.PublicKey, pqKeys []*mldsa.PublicKey, wantCtx string) error {
	return releasesig.VerifyDualManifestSignature(manifest, edSig, pqEnvelope, edKeys, pqKeys, wantCtx)
}

func PinnedReleaseKeyrings() ([]ed25519.PublicKey, []*mldsa.PublicKey, error) {
	return releasesig.PinnedReleaseKeyrings()
}

func ActiveReleaseKeyrings() ([]ed25519.PublicKey, []*mldsa.PublicKey, error) {
	if testKeyringsFn != nil {
		return testKeyringsFn()
	}
	return releasesig.ActiveReleaseKeyrings()
}
