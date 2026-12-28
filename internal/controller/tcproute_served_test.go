// SPDX-License-Identifier: BSD-3-Clause

package controller

import (
	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	"k8s.io/client-go/rest"
	"sigs.k8s.io/controller-runtime/pkg/client/apiutil"

	"github.com/netbirdio/kubernetes-operator/internal/gatewayutil"
)

var _ = Describe("TCPRoute detection", func() {
	It("reports TCPRoute as not served with the standard channel CRDs", func() {
		httpClient, err := rest.HTTPClientFor(cfg)
		Expect(err).NotTo(HaveOccurred())
		mapper, err := apiutil.NewDynamicRESTMapper(cfg, httpClient)
		Expect(err).NotTo(HaveOccurred())

		served, err := gatewayutil.TCPRouteServed(mapper)
		Expect(err).NotTo(HaveOccurred())
		Expect(served).To(BeFalse())
	})
})
