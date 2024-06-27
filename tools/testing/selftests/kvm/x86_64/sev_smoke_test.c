// SPDX-License-Identifier: GPL-2.0-only
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <math.h>

#include "test_util.h"
#include "kvm_util.h"
#include "processor.h"
#include "svm_util.h"
#include "linux/psp-sev.h"
#include "sev.h"


#define XFEATURE_MASK_X87_AVX (XFEATURE_MASK_FP | XFEATURE_MASK_SSE | XFEATURE_MASK_YMM)

static void guest_sev_snp_code(void)
{
	GUEST_ASSERT(rdmsr(MSR_AMD64_SEV) & MSR_AMD64_SEV_ENABLED);
	GUEST_ASSERT(rdmsr(MSR_AMD64_SEV) & MSR_AMD64_SEV_ES_ENABLED);
	GUEST_ASSERT(rdmsr(MSR_AMD64_SEV) & MSR_AMD64_SEV_SNP_ENABLED);

	wrmsr(MSR_AMD64_SEV_ES_GHCB, GHCB_MSR_TERM_REQ);
	__asm__ __volatile__("rep; vmmcall");
}

static void guest_sev_es_code(void)
{
	/* TODO: Check CPUID after GHCB-based hypercall support is added. */
	GUEST_ASSERT(rdmsr(MSR_AMD64_SEV) & MSR_AMD64_SEV_ENABLED);
	GUEST_ASSERT(rdmsr(MSR_AMD64_SEV) & MSR_AMD64_SEV_ES_ENABLED);

	/*
	 * TODO: Add GHCB and ucall support for SEV-ES guests.  For now, simply
	 * force "termination" to signal "done" via the GHCB MSR protocol.
	 */
	wrmsr(MSR_AMD64_SEV_ES_GHCB, GHCB_MSR_TERM_REQ);
	__asm__ __volatile__("rep; vmmcall");
}

static void guest_sev_code(void)
{
	GUEST_ASSERT(this_cpu_has(X86_FEATURE_SEV));
	GUEST_ASSERT(rdmsr(MSR_AMD64_SEV) & MSR_AMD64_SEV_ENABLED);

	GUEST_DONE();
}

/* Stash state passed via VMSA before any compiled code runs.  */
extern void guest_code_xsave(void);
asm("guest_code_xsave:\n"
    "mov $-1, %eax\n"
    "mov $-1, %edx\n"
    "xsave (%rdi)\n"
    "jmp guest_sev_es_code");

static void compare_xsave(u8 *from_host, u8 *from_guest)
{
	int i;
	bool bad = false;
	for (i = 0; i < 4095; i++) {
		if (from_host[i] != from_guest[i]) {
			printf("mismatch at %02hhx | %02hhx %02hhx\n", i, from_host[i], from_guest[i]);
			bad = true;
		}
	}

	if (bad)
		abort();
}

static void test_sync_vmsa(uint32_t type, uint32_t policy)
{
	struct kvm_vcpu *vcpu;
	struct kvm_vm *vm;
	vm_vaddr_t gva;
	void *hva;

	double x87val = M_PI;
	struct kvm_xsave __attribute__((aligned(64))) xsave = { 0 };
	struct kvm_sregs sregs;
	struct kvm_xcrs xcrs = {
		.nr_xcrs = 1,
		.xcrs[0].xcr = 0,
		.xcrs[0].value = XFEATURE_MASK_X87_AVX,
	};

	TEST_ASSERT(type != KVM_X86_SEV_VM,
		    "sync_vmsa only supported for SEV-ES and SNP policies");

	vm = vm_sev_create_with_one_vcpu(type, guest_code_xsave, &vcpu);
	gva = vm_vaddr_alloc_shared(vm, PAGE_SIZE, KVM_UTIL_MIN_VADDR,
				    MEM_REGION_TEST_DATA);
	hva = addr_gva2hva(vm, gva);

	vcpu_args_set(vcpu, 1, gva);

	vcpu_sregs_get(vcpu, &sregs);
	sregs.cr4 |= X86_CR4_OSFXSR | X86_CR4_OSXSAVE;
	vcpu_sregs_set(vcpu, &sregs);

	vcpu_xcrs_set(vcpu, &xcrs);
	asm("fninit\n"
	    "vpcmpeqb %%ymm4, %%ymm4, %%ymm4\n"
	    "fldl %3\n"
	    "xsave (%2)\n"
	    "fstp %%st\n"
	    : "=m"(xsave)
	    : "A"(XFEATURE_MASK_X87_AVX), "r"(&xsave), "m" (x87val)
	    : "ymm4", "st", "st(1)", "st(2)", "st(3)", "st(4)", "st(5)", "st(6)", "st(7)");
	vcpu_xsave_set(vcpu, &xsave);

	vm_sev_launch(vm, policy, NULL);

	/* This page is shared, so make it decrypted.  */
	memset(hva, 0, 4096);

	vcpu_run(vcpu);

	TEST_ASSERT(vcpu->run->exit_reason == KVM_EXIT_SYSTEM_EVENT,
		    "Wanted SYSTEM_EVENT, got %s",
		    exit_reason_str(vcpu->run->exit_reason));
	TEST_ASSERT_EQ(vcpu->run->system_event.type, KVM_SYSTEM_EVENT_SEV_TERM);
	TEST_ASSERT_EQ(vcpu->run->system_event.ndata, 1);
	TEST_ASSERT_EQ(vcpu->run->system_event.data[0], GHCB_MSR_TERM_REQ);

	compare_xsave((u8 *)&xsave, (u8 *)hva);

	kvm_vm_free(vm);
}

static void sev_guest_status_assert(struct kvm_vm *vm, uint32_t type)
{
	struct kvm_sev_guest_status status;
	bool cond;
	int ret;

	ret = __vm_sev_ioctl(vm, KVM_SEV_GUEST_STATUS, &status);
	cond = type == KVM_X86_SEV_VM ? (ret == 0) : (ret == -1);
	TEST_ASSERT(cond,
		    "KVM_SEV_GUEST_STATUS should fail, invalid policy.");
}

static void sev_test_launch(uint32_t type, uint64_t policy)
{
	struct kvm_vcpu *vcpu;
	struct kvm_vm *vm;
	bool cond;
	int ret;

	vm = vm_sev_create_with_one_vcpu(type, NULL, &vcpu);
	ret = sev_vm_launch_start(vm, 0);
	cond = type == KVM_X86_SEV_VM ? (ret == 0) : (ret == -1);
	TEST_ASSERT(cond,
		    "KVM_SEV_LAUNCH_START should fail, invalid policy.");

	ret = sev_vm_launch_update(vm, policy);
	cond = type == KVM_X86_SEV_VM ? (ret == 0) : (ret == -1);
	TEST_ASSERT(cond,
		    "KVM_SEV_LAUNCH_UPDATE should fail, invalid policy.");
	sev_guest_status_assert(vm, type);

	ret = sev_vm_launch_measure(vm, alloca(256));
	cond = type == KVM_X86_SEV_VM ? (ret == 0) : (ret == -1);
	TEST_ASSERT(cond,
		    "KVM_SEV_LAUNCH_MEASURE should fail, invalid policy.");
	sev_guest_status_assert(vm, type);

	ret = sev_vm_launch_finish(vm);
	cond = type == KVM_X86_SEV_VM ? (ret == 0) : (ret == -1);
	TEST_ASSERT(cond,
		    "KVM_SEV_LAUNCH_FINISH should fail, invalid policy.");
	sev_guest_status_assert(vm, type);

	kvm_vm_free(vm);
}

static void sev_snp_test_launch_start(uint32_t type, uint64_t policy)
{
	struct kvm_vcpu *vcpu;
	struct kvm_vm *vm;
	uint8_t i;
	int ret;

	for (i = 1; i < 8; i++) {
		vm = vm_sev_create_with_one_vcpu(type, NULL, &vcpu);
		ret = sev_snp_vm_launch(vm, policy, BIT(i));
		TEST_ASSERT(ret == -1 && errno == EINVAL,
			    "KVM_SEV_SNP_LAUNCH_START should fail, invalid flag.");
		kvm_vm_free(vm);
	}

	vm = vm_sev_create_with_one_vcpu(type, NULL, &vcpu);
	ret = sev_snp_vm_launch(vm, 0, 0);
	TEST_ASSERT(ret == -1 && errno == EINVAL,
		    "KVM_SEV_SNP_LAUNCH_START should fail, invalid flag.");
	kvm_vm_free(vm);
}

static void sev_snp_test_launch_update(uint32_t type, uint64_t policy)
{
	struct kvm_vcpu *vcpu;
	struct kvm_vm *vm;
	int ret;

	vm = vm_sev_create_with_one_vcpu(type, NULL, &vcpu);
	sev_snp_vm_launch(vm, policy, 0);

	for (int pgtype = 0; pgtype <= KVM_SEV_SNP_PAGE_TYPE_CPUID; pgtype++) {
		ret = sev_snp_vm_launch_update(vm, pgtype);
		switch (pgtype) {
		case KVM_SEV_SNP_PAGE_TYPE_NORMAL:
			TEST_ASSERT(ret != -1,
				    "KVM_SEV_SNP_LAUNCH_UPDATE should not fail, invalid Page type.");
			break;
		case KVM_SEV_SNP_PAGE_TYPE_ZERO:
		case KVM_SEV_SNP_PAGE_TYPE_UNMEASURED:
		case KVM_SEV_SNP_PAGE_TYPE_SECRETS:
		case KVM_SEV_SNP_PAGE_TYPE_CPUID:
			TEST_ASSERT(ret == -1 && errno == EIO,
				    "KVM_SEV_SNP_LAUNCH_UPDATE should fail, invalid Page type.");
			break;
		default:
			TEST_ASSERT(ret == -1 && errno == EINVAL,
				    "KVM_SEV_SNP_LAUNCH_UPDATE should fail, invalid Page type.");
		}
	}

	kvm_vm_free(vm);
}

void sev_snp_test_launch_finish(uint32_t type, uint64_t policy)
{
	struct kvm_vcpu *vcpu;
	struct kvm_vm *vm;
	int ret;

	vm = vm_sev_create_with_one_vcpu(type, NULL, &vcpu);
	sev_snp_vm_launch(vm, policy, 0);
	sev_snp_vm_launch_update(vm, KVM_SEV_SNP_PAGE_TYPE_NORMAL);

	for (int i = 1; i < 16; i++) {
		ret = sev_snp_vm_launch_finish(vm, BIT(i));
		TEST_ASSERT(ret == -1 && errno == EINVAL,
			    "KVM_SEV_SNP_LAUNCH_FINISH should fail, invalid flag.");
	}

	kvm_vm_free(vm);
}

static void test_sev_negative(uint32_t type, uint64_t policy)
{
	if (type == KVM_X86_SNP_VM) {
		sev_snp_test_launch_start(type, policy);
		sev_snp_test_launch_update(type, policy);
		sev_snp_test_launch_finish(type, policy);

		return;
	}

	sev_test_launch(type, policy);
}

static void test_sev(void *guest_code, uint32_t type, uint64_t policy)
{
	struct kvm_vcpu *vcpu;
	struct kvm_vm *vm;
	struct ucall uc;

	test_sev_negative(type, policy);

	vm = vm_sev_create_with_one_vcpu(type, guest_code, &vcpu);

	/* TODO: Validate the measurement is as expected. */
	vm_sev_launch(vm, policy, NULL);

	for (;;) {
		vcpu_run(vcpu);

		if (vm->type == KVM_X86_SEV_ES_VM || vm->type == KVM_X86_SNP_VM) {
			TEST_ASSERT(vcpu->run->exit_reason == KVM_EXIT_SYSTEM_EVENT,
				    "Wanted SYSTEM_EVENT, got %s",
				    exit_reason_str(vcpu->run->exit_reason));
			TEST_ASSERT_EQ(vcpu->run->system_event.type, KVM_SYSTEM_EVENT_SEV_TERM);
			TEST_ASSERT_EQ(vcpu->run->system_event.ndata, 1);
			TEST_ASSERT_EQ(vcpu->run->system_event.data[0], GHCB_MSR_TERM_REQ);
			break;
		}

		switch (get_ucall(vcpu, &uc)) {
		case UCALL_SYNC:
			continue;
		case UCALL_DONE:
			return;
		case UCALL_ABORT:
			REPORT_GUEST_ASSERT(uc);
		default:
			TEST_FAIL("Unexpected exit: %s",
				  exit_reason_str(vcpu->run->exit_reason));
		}
	}

	kvm_vm_free(vm);
}

int main(int argc, char *argv[])
{
	TEST_REQUIRE(kvm_cpu_has(X86_FEATURE_SEV));

	test_sev(guest_sev_code, KVM_X86_SEV_VM, SEV_POLICY_NO_DBG);
	test_sev(guest_sev_code, KVM_X86_SEV_VM, 0);

	if (kvm_cpu_has(X86_FEATURE_SEV_ES)) {
		test_sev(guest_sev_es_code, KVM_X86_SEV_ES_VM, SEV_POLICY_ES | SEV_POLICY_NO_DBG);
		test_sev(guest_sev_es_code, KVM_X86_SEV_ES_VM, SEV_POLICY_ES);

		if (kvm_has_cap(KVM_CAP_XCRS) &&
		    (xgetbv(0) & XFEATURE_MASK_X87_AVX) == XFEATURE_MASK_X87_AVX) {
			test_sync_vmsa(KVM_X86_SEV_ES_VM, SEV_POLICY_ES);
			test_sync_vmsa(KVM_X86_SEV_ES_VM, SEV_POLICY_ES | SEV_POLICY_NO_DBG);
		}
	}

	if (kvm_cpu_has(X86_FEATURE_SEV_SNP) && is_kvm_snp_supported()) {
		test_sev(guest_sev_snp_code, KVM_X86_SNP_VM, SNP_POLICY_SMT | SNP_POLICY_RSVD_MBO);

		if (kvm_has_cap(KVM_CAP_XCRS) &&
		    (xgetbv(0) & XFEATURE_MASK_X87_AVX) == XFEATURE_MASK_X87_AVX) {
			test_sync_vmsa(KVM_X86_SNP_VM, SNP_POLICY_SMT | SNP_POLICY_RSVD_MBO);
		}
	}

	return 0;
}
