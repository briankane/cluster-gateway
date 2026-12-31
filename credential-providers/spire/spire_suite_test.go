package spire_test

import (
	"testing"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
)

func TestSpire(t *testing.T) {
	RegisterFailHandler(Fail)
	RunSpecs(t, "SPIRE Provider Suite")
}
