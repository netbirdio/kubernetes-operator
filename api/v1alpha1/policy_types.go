// SPDX-License-Identifier: BSD-3-Clause

package v1alpha1

import (
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// PolicySpec defines the desired state of Policy. A policy holds one rule that lets the
// peers of the source groups reach the peers and network resources of the destination
// groups.
//
// The operator owns the whole Netbird policy and replaces it with the spec whenever it
// differs. Posture checks and rule descriptions are not part of the spec: changes to
// them made outside the cluster are not reverted, but the next update removes them.
// +kubebuilder:validation:XValidation:rule="!((has(self.ports) && size(self.ports) > 0) || (has(self.portRanges) && size(self.portRanges) > 0)) || self.protocol in ['tcp', 'udp']",message="ports and portRanges require protocol tcp or udp"
// +kubebuilder:validation:XValidation:rule="!(has(self.ports) && size(self.ports) > 0 && has(self.portRanges) && size(self.portRanges) > 0)",message="ports and portRanges cannot both be set"
type PolicySpec struct {
	// Name of the policy. Netbird lets several policies share a name, but Policies must
	// not: a Netbird policy that already has this name is adopted, unless another Policy
	// or an NBPolicy owns it or more than one policy has the name, which sets
	// Ready=False with reason Conflict, and so does renaming a Policy to a name another
	// policy has. An adopted policy that differs from the spec is brought to it, which
	// replaces its rules and removes its posture checks. Deleting the Policy deletes the
	// policy its status records, so a policy with this name that it had not adopted yet
	// is left alone. Owners are only known within one cluster: Policies with the same
	// name in clusters that share a Netbird account adopt, change and delete the same
	// policy.
	// +kubebuilder:validation:MinLength=1
	Name string `json:"name"`

	// Description of the policy.
	// +optional
	Description string `json:"description,omitempty"`

	// Enabled sets whether the policy is applied.
	// +optional
	// +kubebuilder:default=true
	Enabled *bool `json:"enabled,omitempty"`

	// Action accepts or drops the traffic the rule matches.
	// +optional
	// +kubebuilder:validation:Enum=accept;drop
	// +kubebuilder:default=accept
	Action string `json:"action,omitempty"`

	// SourceGroups are the groups whose peers the rule applies to. A name or id cannot
	// be empty: Netbird answers a lookup without a name with every group, and the rule
	// would be given whichever comes first. A local reference needs a name too.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:items:XValidation:rule="!has(self.name) || size(self.name) > 0",message="name cannot be empty"
	// +kubebuilder:validation:items:XValidation:rule="!has(self.id) || size(self.id) > 0",message="id cannot be empty"
	// +kubebuilder:validation:items:XValidation:rule="!has(self.localRef) || (has(self.localRef.name) && size(self.localRef.name) > 0)",message="localRef name cannot be empty"
	SourceGroups []GroupReference `json:"sourceGroups"`

	// DestinationGroups are the groups whose peers and resources the source peers reach.
	// A name, id or local reference name cannot be empty, as in the source groups.
	// +kubebuilder:validation:MinItems=1
	// +kubebuilder:validation:items:XValidation:rule="!has(self.name) || size(self.name) > 0",message="name cannot be empty"
	// +kubebuilder:validation:items:XValidation:rule="!has(self.id) || size(self.id) > 0",message="id cannot be empty"
	// +kubebuilder:validation:items:XValidation:rule="!has(self.localRef) || (has(self.localRef.name) && size(self.localRef.name) > 0)",message="localRef name cannot be empty"
	DestinationGroups []GroupReference `json:"destinationGroups"`

	// Protocol of the traffic the rule matches.
	// +optional
	// +kubebuilder:validation:Enum=all;tcp;udp;icmp
	// +kubebuilder:default=all
	Protocol string `json:"protocol,omitempty"`

	// Ports the rule matches. Requires protocol tcp or udp, and cannot be combined with
	// port ranges, which Netbird refuses: write single ports as ranges of one to match
	// both. Without ports or port ranges, every port matches.
	// +optional
	// +listType=set
	// +kubebuilder:validation:items:Minimum=1
	// +kubebuilder:validation:items:Maximum=65535
	Ports []int32 `json:"ports,omitempty"`

	// PortRanges the rule matches. Requires protocol tcp or udp, and cannot be combined
	// with ports.
	// +optional
	PortRanges []PortRange `json:"portRanges,omitempty"`

	// Bidirectional lets the destination peers also reach the source peers.
	// +optional
	Bidirectional bool `json:"bidirectional,omitempty"`
}

// PortRange is an inclusive range of ports.
// +kubebuilder:validation:XValidation:rule="self.start <= self.end",message="start must not be greater than end"
type PortRange struct {
	// Start is the first port of the range.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	Start int32 `json:"start"`

	// End is the last port of the range.
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=65535
	End int32 `json:"end"`
}

// PolicyStatus defines the observed state of Policy.
type PolicyStatus struct {
	// ObservedGeneration is the last reconciled generation.
	// +optional
	ObservedGeneration int64 `json:"observedGeneration,omitempty"`

	// Conditions holds the conditions for the Policy.
	// +listType=map
	// +listMapKey=type
	// +optional
	Conditions []metav1.Condition `json:"conditions,omitempty"`

	// PolicyID is the id of the Netbird policy that the Policy created or adopted.
	// +optional
	PolicyID string `json:"policyID,omitempty"`
}

// +kubebuilder:object:root=true
// +kubebuilder:subresource:status
// +kubebuilder:resource
// +kubebuilder:printcolumn:name="Ready",type="string",JSONPath=".status.conditions[?(@.type==\"Ready\")].status",description=""
// +kubebuilder:printcolumn:name="Age",type="date",JSONPath=".metadata.creationTimestamp",description=""

// Policy is the Schema for the policies API.
//
// A Policy is namespaced, but the Netbird policy it manages applies to the whole
// account, and its groups can be any group of the account. Whoever can create or update
// Policies can therefore let any group reach any other, and, since a Policy adopts the
// Netbird policy with its name, take over, rewrite and delete any policy with a unique
// name that no other Policy or NBPolicy owns, the account's default policy included.
// Grant those rights on policies.netbird.io as you would access to the Netbird account.
type Policy struct {
	metav1.TypeMeta   `json:",inline"`
	metav1.ObjectMeta `json:"metadata,omitempty"`

	// +required
	Spec PolicySpec `json:"spec"`

	// +kubebuilder:default={"observedGeneration":-1}
	Status PolicyStatus `json:"status,omitempty"`
}

// GetConditions returns the status conditions of the object.
func (p *Policy) GetConditions() []metav1.Condition {
	return p.Status.Conditions
}

// SetConditions sets the status conditions on the object.
func (p *Policy) SetConditions(conditions []metav1.Condition) {
	p.Status.Conditions = conditions
}

// +kubebuilder:object:root=true

// PolicyList contains a list of Policy.
type PolicyList struct {
	metav1.TypeMeta `json:",inline"`
	metav1.ListMeta `json:"metadata,omitzero"`
	Items           []Policy `json:"items"`
}

func init() {
	SchemeBuilder.Register(&Policy{}, &PolicyList{})
}
