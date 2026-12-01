package dispatch

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// Node inventory reports are display data: a Cortex node's self-reported GPUs,
// signed by its current service key and stored by Builders. They never enter
// dispatch, settlement or a chain message. See docs/NODE_INVENTORY_REPORT.md.
const (
	NodeInventoryReportDomainV1 = "TRUEOPEN_NODE_INVENTORY_REPORT_V1"
	GPUUUIDDomainV1             = "TRUEOPEN_GPU_UUID_V1"

	MaxNodeInventoryGPUs         = 16
	MaxNodeInventoryGPUMemoryMiB = 1 << 20
)

// ErrNodeInventory marks a report that is well formed protobuf but outside the
// contract's bounds.
var ErrNodeInventory = errors.New("dispatch: node inventory report")

var (
	gpuUUIDPattern = regexp.MustCompile(`^gpu-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	regionPattern  = regexp.MustCompile(`^[A-Z]{2}$`)
)

// GPUUUIDHash returns H_FIELDS_V1("TRUEOPEN_GPU_UUID_V1", lower(uuid)). The
// driver's text form is lower-cased first; anything that is not then a GPU
// UUID is refused rather than hashed, so two spellings of one card always
// collapse to one value.
func GPUUUIDHash(uuid string) ([32]byte, error) {
	lower := strings.ToLower(uuid)
	if !gpuUUIDPattern.MatchString(lower) {
		return [32]byte{}, fmt.Errorf("%w: GPU UUID %q", ErrNodeInventory, uuid)
	}
	return HashFields(GPUUUIDDomainV1, []byte(lower)), nil
}

// ValidateNodeInventoryReport applies the stateless bounds of a
// nexus.v1.NodeInventoryReportV1: strict decoding, the canonical operator
// address, the height window, string and GPU bounds, and index order. It does
// not check the chain (registration, current nonce, signature key), the
// receiver's height or replay; those are the Builder's admission steps.
func ValidateNodeInventoryReport(raw []byte, maxValidityBlocks uint64) error {
	const name = "nexus.v1.NodeInventoryReportV1"
	report, err := decode(name, raw, 0)
	if err != nil {
		return err
	}
	if _, err = AddressBytes(string(bytesAt(report, 2))); err != nil {
		return fmt.Errorf("%w: operator_address: %v", ErrNodeInventory, err)
	}
	if len(bytesAt(report, 1)) == 0 {
		return fmt.Errorf("%w: chain_id is required", ErrNodeInventory)
	}
	if scalarAt(report, 3) == 0 {
		return fmt.Errorf("%w: service_authorization_nonce is required", ErrNodeInventory)
	}
	if scalarAt(report, 4) == 0 {
		return fmt.Errorf("%w: report_sequence is required", ErrNodeInventory)
	}
	issued, expiry := scalarAt(report, 5), scalarAt(report, 6)
	if expiry <= issued || expiry-issued > maxValidityBlocks {
		return fmt.Errorf("%w: expiry_height must be in (issued_height, issued_height+%d]", ErrNodeInventory, maxValidityBlocks)
	}
	if region := bytesAt(report, 7); len(region) != 0 && !regionPattern.Match(region) {
		return fmt.Errorf("%w: region must be empty or ISO 3166-1 alpha-2", ErrNodeInventory)
	}
	for _, field := range []struct {
		number   uint32
		name     string
		min, max int
	}{{8, "cortex_version", 1, 64}, {9, "driver_version", 0, 32}, {10, "cuda_version", 0, 16}} {
		if err = printableASCII(bytesAt(report, field.number), field.min, field.max); err != nil {
			return fmt.Errorf("%w: %s %v", ErrNodeInventory, field.name, err)
		}
	}
	gpus := report[11]
	if len(gpus) == 0 || len(gpus) > MaxNodeInventoryGPUs {
		return fmt.Errorf("%w: 1..%d GPUs required", ErrNodeInventory, MaxNodeInventoryGPUs)
	}
	for i, entry := range gpus {
		gpu, err := decode("nexus.v1.GpuDeviceV1", entry.bytes, 1)
		if err != nil {
			return err
		}
		index := scalarAt(gpu, 1)
		if index >= MaxNodeInventoryGPUs {
			return fmt.Errorf("%w: GPU index %d", ErrNodeInventory, index)
		}
		if i > 0 {
			previous, _ := decode("nexus.v1.GpuDeviceV1", gpus[i-1].bytes, 1)
			if index <= scalarAt(previous, 1) {
				return fmt.Errorf("%w: GPU indexes must be strictly ascending", ErrNodeInventory)
			}
		}
		if err = printableASCII(bytesAt(gpu, 2), 1, 64); err != nil {
			return fmt.Errorf("%w: product_name %v", ErrNodeInventory, err)
		}
		if memory := scalarAt(gpu, 3); memory == 0 || memory > MaxNodeInventoryGPUMemoryMiB {
			return fmt.Errorf("%w: memory_total_mib %d", ErrNodeInventory, memory)
		}
		if hash := bytesAt(gpu, 4); len(hash) != 32 || bytes.Equal(hash, make([]byte, 32)) {
			return fmt.Errorf("%w: uuid_hash must be a non-zero raw32", ErrNodeInventory)
		}
	}
	if len(bytesAt(report, 12)) != 64 {
		return fmt.Errorf("%w: service_signature must be raw64", ErrNodeInventory)
	}
	return nil
}

func printableASCII(value []byte, min, max int) error {
	if len(value) < min || len(value) > max {
		return fmt.Errorf("length %d outside %d..%d", len(value), min, max)
	}
	for _, b := range value {
		if b < 0x20 || b > 0x7e {
			return errors.New("must be printable ASCII")
		}
	}
	return nil
}
