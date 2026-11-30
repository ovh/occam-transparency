//! The declarations of `nvml.h` this crate uses, written from the header and
//! cited line by line. Declarations only: nothing here calls anything.
//!
//! The header is NVML 13.4.92 (`NVML_API_VERSION` 13, nvml.h:111), as
//! vendored by NVIDIA/go-nvml at `pkg/nvml/nvml.h` (commit
//! `1a1e86da474d340d7cf58274588f4a4afc8772e7`, sha256
//! `c5de65a896402f4770b14e12128016ff974104b569ac08b4ba2aee8e66f5d9bf`, read on
//! 2026-10-12). No text of the header is copied here; every type and constant
//! below is written from it, and its notice asks that this notice travel
//! with any use of it (nvml.h:3-37), verbatim:
//!
//! > Copyright 1993-2026 NVIDIA Corporation.  All rights reserved.
//! >
//! > NOTICE TO USER:
//! >
//! > This source code is subject to NVIDIA ownership rights under U.S. and
//! > international Copyright laws.  Users and possessors of this source code
//! > are hereby granted a nonexclusive, royalty-free license to use this code
//! > in individual and commercial software.
//! >
//! > NVIDIA MAKES NO REPRESENTATION ABOUT THE SUITABILITY OF THIS SOURCE
//! > CODE FOR ANY PURPOSE.  IT IS PROVIDED "AS IS" WITHOUT EXPRESS OR
//! > IMPLIED WARRANTY OF ANY KIND.  NVIDIA DISCLAIMS ALL WARRANTIES WITH
//! > REGARD TO THIS SOURCE CODE, INCLUDING ALL IMPLIED WARRANTIES OF
//! > MERCHANTABILITY, NONINFRINGEMENT, AND FITNESS FOR A PARTICULAR PURPOSE.
//! > IN NO EVENT SHALL NVIDIA BE LIABLE FOR ANY SPECIAL, INDIRECT, INCIDENTAL,
//! > OR CONSEQUENTIAL DAMAGES, OR ANY DAMAGES WHATSOEVER RESULTING FROM LOSS
//! > OF USE, DATA OR PROFITS,  WHETHER IN AN ACTION OF CONTRACT, NEGLIGENCE
//! > OR OTHER TORTIOUS ACTION,  ARISING OUT OF OR IN CONNECTION WITH THE USE
//! > OR PERFORMANCE OF THIS SOURCE CODE.
//! >
//! > U.S. Government End Users.   This source code is a "commercial item" as
//! > that term is defined at  48 C.F.R. 2.101 (OCT 1995), consisting  of
//! > "commercial computer  software"  and "commercial computer software
//! > documentation" as such terms are  used in 48 C.F.R. 12.212 (SEPT 1995)
//! > and is provided to the U.S. Government only as a commercial end item.
//! > Consistent with 48 C.F.R.12.212 and 48 C.F.R. 227.7202-1 through
//! > 227.7202-4 (JUNE 1995), all U.S. Government End Users acquire the
//! > source code with only those rights set forth herein.
//! >
//! > Any use of this source code in individual and commercial software must
//! > include, in the user documentation and internal comments to the code,
//! > the above Disclaimer and U.S. Government End Users Notice.
//!
//! The function names are the `_v2` ones the header maps the unversioned
//! names to by default (nvml.h:119-122). NVIDIA's C++ attestation SDK loads
//! `nvmlDeviceGetCount` and `nvmlDeviceGetHandleByIndex` unsuffixed
//! (attestation-sdk `nv-attestation-sdk-cpp/src/gpu/nvml_client.cpp:169-170`,
//! commit `11b2bfeb42a1158aa08744603ecb239ccb3d2265`), the v1 ABI, which does
//! not count a GPU the caller may not talk to (nvml.h:5085-5090). This crate
//! takes `_v2`, so such a GPU is counted and its handle is refused
//! `NVML_ERROR_NO_PERMISSION`, an error and never a GPU fewer.

use std::ffi::{c_char, c_uint, c_void};

/// The soname loaded at run time, as NVIDIA's own clients load it
/// (nvml_client.cpp:194-195; go-nvtrust through go-nvml). Never linked at
/// build time: this crate has no build script and no `links` key.
pub const SONAME: &str = "libnvidia-ml.so.1";

/// `nvmlReturn_t` (nvml.h:1519-1554), a C `enum`: an `int` the ABI passes
/// like an `unsigned int`, every value of the header being non-negative.
#[repr(transparent)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ReturnCode(pub u32);

/// One row of [`ReturnCode::ALL`]: a code and its name in the header.
pub type NamedCode = (ReturnCode, &'static str);

impl ReturnCode {
    /// `NVML_SUCCESS` (nvml.h:1522).
    pub const SUCCESS: Self = Self(0);
    /// `NVML_ERROR_UNINITIALIZED` (nvml.h:1523).
    pub const UNINITIALIZED: Self = Self(1);
    /// `NVML_ERROR_INVALID_ARGUMENT` (nvml.h:1524).
    pub const INVALID_ARGUMENT: Self = Self(2);
    /// `NVML_ERROR_NOT_SUPPORTED` (nvml.h:1525).
    pub const NOT_SUPPORTED: Self = Self(3);
    /// `NVML_ERROR_NO_PERMISSION` (nvml.h:1526).
    pub const NO_PERMISSION: Self = Self(4);
    /// `NVML_ERROR_ALREADY_INITIALIZED` (nvml.h:1527), deprecated by NVIDIA.
    pub const ALREADY_INITIALIZED: Self = Self(5);
    /// `NVML_ERROR_NOT_FOUND` (nvml.h:1528).
    pub const NOT_FOUND: Self = Self(6);
    /// `NVML_ERROR_INSUFFICIENT_SIZE` (nvml.h:1529).
    pub const INSUFFICIENT_SIZE: Self = Self(7);
    /// `NVML_ERROR_INSUFFICIENT_POWER` (nvml.h:1530).
    pub const INSUFFICIENT_POWER: Self = Self(8);
    /// `NVML_ERROR_DRIVER_NOT_LOADED` (nvml.h:1531).
    pub const DRIVER_NOT_LOADED: Self = Self(9);
    /// `NVML_ERROR_TIMEOUT` (nvml.h:1532).
    pub const TIMEOUT: Self = Self(10);
    /// `NVML_ERROR_IRQ_ISSUE` (nvml.h:1533).
    pub const IRQ_ISSUE: Self = Self(11);
    /// `NVML_ERROR_LIBRARY_NOT_FOUND` (nvml.h:1534).
    pub const LIBRARY_NOT_FOUND: Self = Self(12);
    /// `NVML_ERROR_FUNCTION_NOT_FOUND` (nvml.h:1535).
    pub const FUNCTION_NOT_FOUND: Self = Self(13);
    /// `NVML_ERROR_CORRUPTED_INFOROM` (nvml.h:1536).
    pub const CORRUPTED_INFOROM: Self = Self(14);
    /// `NVML_ERROR_GPU_IS_LOST` (nvml.h:1537).
    pub const GPU_IS_LOST: Self = Self(15);
    /// `NVML_ERROR_RESET_REQUIRED` (nvml.h:1538).
    pub const RESET_REQUIRED: Self = Self(16);
    /// `NVML_ERROR_OPERATING_SYSTEM` (nvml.h:1539).
    pub const OPERATING_SYSTEM: Self = Self(17);
    /// `NVML_ERROR_LIB_RM_VERSION_MISMATCH` (nvml.h:1540).
    pub const LIB_RM_VERSION_MISMATCH: Self = Self(18);
    /// `NVML_ERROR_IN_USE` (nvml.h:1541).
    pub const IN_USE: Self = Self(19);
    /// `NVML_ERROR_MEMORY` (nvml.h:1542).
    pub const MEMORY: Self = Self(20);
    /// `NVML_ERROR_NO_DATA` (nvml.h:1543).
    pub const NO_DATA: Self = Self(21);
    /// `NVML_ERROR_VGPU_ECC_NOT_SUPPORTED` (nvml.h:1544).
    pub const VGPU_ECC_NOT_SUPPORTED: Self = Self(22);
    /// `NVML_ERROR_INSUFFICIENT_RESOURCES` (nvml.h:1545).
    pub const INSUFFICIENT_RESOURCES: Self = Self(23);
    /// `NVML_ERROR_FREQ_NOT_SUPPORTED` (nvml.h:1546).
    pub const FREQ_NOT_SUPPORTED: Self = Self(24);
    /// `NVML_ERROR_ARGUMENT_VERSION_MISMATCH` (nvml.h:1547).
    pub const ARGUMENT_VERSION_MISMATCH: Self = Self(25);
    /// `NVML_ERROR_DEPRECATED` (nvml.h:1548).
    pub const DEPRECATED: Self = Self(26);
    /// `NVML_ERROR_NOT_READY` (nvml.h:1549).
    pub const NOT_READY: Self = Self(27);
    /// `NVML_ERROR_GPU_NOT_FOUND` (nvml.h:1550).
    pub const GPU_NOT_FOUND: Self = Self(28);
    /// `NVML_ERROR_INVALID_STATE` (nvml.h:1551).
    pub const INVALID_STATE: Self = Self(29);
    /// `NVML_ERROR_RESET_TYPE_NOT_SUPPORTED` (nvml.h:1552).
    pub const RESET_TYPE_NOT_SUPPORTED: Self = Self(30);
    /// `NVML_ERROR_UNKNOWN` (nvml.h:1553).
    pub const UNKNOWN: Self = Self(999);

    /// Every code of the header with its name, in the header's order.
    pub const ALL: [NamedCode; 32] = [
        (Self::SUCCESS, "NVML_SUCCESS"),
        (Self::UNINITIALIZED, "NVML_ERROR_UNINITIALIZED"),
        (Self::INVALID_ARGUMENT, "NVML_ERROR_INVALID_ARGUMENT"),
        (Self::NOT_SUPPORTED, "NVML_ERROR_NOT_SUPPORTED"),
        (Self::NO_PERMISSION, "NVML_ERROR_NO_PERMISSION"),
        (Self::ALREADY_INITIALIZED, "NVML_ERROR_ALREADY_INITIALIZED"),
        (Self::NOT_FOUND, "NVML_ERROR_NOT_FOUND"),
        (Self::INSUFFICIENT_SIZE, "NVML_ERROR_INSUFFICIENT_SIZE"),
        (Self::INSUFFICIENT_POWER, "NVML_ERROR_INSUFFICIENT_POWER"),
        (Self::DRIVER_NOT_LOADED, "NVML_ERROR_DRIVER_NOT_LOADED"),
        (Self::TIMEOUT, "NVML_ERROR_TIMEOUT"),
        (Self::IRQ_ISSUE, "NVML_ERROR_IRQ_ISSUE"),
        (Self::LIBRARY_NOT_FOUND, "NVML_ERROR_LIBRARY_NOT_FOUND"),
        (Self::FUNCTION_NOT_FOUND, "NVML_ERROR_FUNCTION_NOT_FOUND"),
        (Self::CORRUPTED_INFOROM, "NVML_ERROR_CORRUPTED_INFOROM"),
        (Self::GPU_IS_LOST, "NVML_ERROR_GPU_IS_LOST"),
        (Self::RESET_REQUIRED, "NVML_ERROR_RESET_REQUIRED"),
        (Self::OPERATING_SYSTEM, "NVML_ERROR_OPERATING_SYSTEM"),
        (Self::LIB_RM_VERSION_MISMATCH, "NVML_ERROR_LIB_RM_VERSION_MISMATCH"),
        (Self::IN_USE, "NVML_ERROR_IN_USE"),
        (Self::MEMORY, "NVML_ERROR_MEMORY"),
        (Self::NO_DATA, "NVML_ERROR_NO_DATA"),
        (Self::VGPU_ECC_NOT_SUPPORTED, "NVML_ERROR_VGPU_ECC_NOT_SUPPORTED"),
        (Self::INSUFFICIENT_RESOURCES, "NVML_ERROR_INSUFFICIENT_RESOURCES"),
        (Self::FREQ_NOT_SUPPORTED, "NVML_ERROR_FREQ_NOT_SUPPORTED"),
        (Self::ARGUMENT_VERSION_MISMATCH, "NVML_ERROR_ARGUMENT_VERSION_MISMATCH"),
        (Self::DEPRECATED, "NVML_ERROR_DEPRECATED"),
        (Self::NOT_READY, "NVML_ERROR_NOT_READY"),
        (Self::GPU_NOT_FOUND, "NVML_ERROR_GPU_NOT_FOUND"),
        (Self::INVALID_STATE, "NVML_ERROR_INVALID_STATE"),
        (Self::RESET_TYPE_NOT_SUPPORTED, "NVML_ERROR_RESET_TYPE_NOT_SUPPORTED"),
        (Self::UNKNOWN, "NVML_ERROR_UNKNOWN"),
    ];

    /// The header's name of this code, or `None` for a value the header
    /// does not declare (a newer library's).
    #[must_use]
    pub fn name(self) -> Option<&'static str> {
        Self::ALL.iter().find(|(code, _)| *code == self).map(|(_, name)| *name)
    }
}

impl std::fmt::Display for ReturnCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.name() {
            Some(name) => write!(f, "{name} ({})", self.0),
            None => write!(f, "NVML return code {} (not in nvml.h 13.4.92)", self.0),
        }
    }
}

/// `nvmlDevice_t` (nvml.h:158-161): a struct holding one opaque pointer,
/// passed by value. Never dereferenced on this side.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct NvmlDevice {
    /// `struct nvmlDevice_st* handle`, opaque.
    pub handle: *mut c_void,
}

/// `NVML_DEVICE_ARCH_HOPPER` (nvml.h:1778).
pub const ARCH_HOPPER: u32 = 9;
/// `NVML_DEVICE_ARCH_BLACKWELL` (nvml.h:1780).
pub const ARCH_BLACKWELL: u32 = 10;
/// `NVML_DEVICE_ARCH_UNKNOWN` (nvml.h:1789).
pub const ARCH_UNKNOWN: u32 = 0xffff_ffff;

/// `nvmlConfComputeSystemState_t` (nvml.h:4091-4095).
///
/// Its values are `NVML_CC_SYSTEM_ENVIRONMENT_*` (nvml.h:4081-4083),
/// `NVML_CC_SYSTEM_FEATURE_*` (nvml.h:4088-4089) and
/// `NVML_CC_SYSTEM_DEVTOOLS_MODE_*` (nvml.h:4075-4076).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ConfComputeSystemState {
    /// `unsigned int environment`.
    pub environment: c_uint,
    /// `unsigned int ccFeature`.
    pub cc_feature: c_uint,
    /// `unsigned int devToolsMode`.
    pub dev_tools_mode: c_uint,
}

/// `NVML_CC_ACCEPTING_CLIENT_REQUESTS_FALSE` (nvml.h:4131).
pub const CC_ACCEPTING_CLIENT_REQUESTS_FALSE: u32 = 0;
/// `NVML_CC_ACCEPTING_CLIENT_REQUESTS_TRUE` (nvml.h:4132).
pub const CC_ACCEPTING_CLIENT_REQUESTS_TRUE: u32 = 1;

/// `NVML_GPU_CERT_CHAIN_SIZE` (nvml.h:4137).
pub const GPU_CERT_CHAIN_SIZE: usize = 0x1000;
/// `NVML_GPU_ATTESTATION_CERT_CHAIN_SIZE` (nvml.h:4138).
pub const GPU_ATTESTATION_CERT_CHAIN_SIZE: usize = 0x1400;

/// `nvmlConfComputeGpuCertificate_t` (nvml.h:4140-4145), 9224 bytes.
#[repr(C)]
#[derive(Clone, Debug)]
pub struct ConfComputeGpuCertificate {
    /// `unsigned int certChainSize`.
    pub cert_chain_size: c_uint,
    /// `unsigned int attestationCertChainSize`.
    pub attestation_cert_chain_size: c_uint,
    /// `unsigned char certChain[NVML_GPU_CERT_CHAIN_SIZE]`.
    pub cert_chain: [u8; GPU_CERT_CHAIN_SIZE],
    /// `unsigned char attestationCertChain[NVML_GPU_ATTESTATION_CERT_CHAIN_SIZE]`.
    pub attestation_cert_chain: [u8; GPU_ATTESTATION_CERT_CHAIN_SIZE],
}

impl ConfComputeGpuCertificate {
    /// Every byte zero, as NVIDIA's C++ client value-initialises it
    /// (nvml_client.cpp:302).
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            cert_chain_size: 0,
            attestation_cert_chain_size: 0,
            cert_chain: [0; GPU_CERT_CHAIN_SIZE],
            attestation_cert_chain: [0; GPU_ATTESTATION_CERT_CHAIN_SIZE],
        }
    }
}

/// `NVML_CC_GPU_CEC_NONCE_SIZE` (nvml.h:4150): the nonce the caller writes
/// into the report structure before the call.
pub const CC_GPU_CEC_NONCE_SIZE: usize = 0x20;
/// `NVML_CC_GPU_ATTESTATION_REPORT_SIZE` (nvml.h:4151).
pub const CC_GPU_ATTESTATION_REPORT_SIZE: usize = 0x2000;
/// `NVML_CC_GPU_CEC_ATTESTATION_REPORT_SIZE` (nvml.h:4152).
pub const CC_GPU_CEC_ATTESTATION_REPORT_SIZE: usize = 0x1000;
/// `NVML_CC_CEC_ATTESTATION_REPORT_NOT_PRESENT` (nvml.h:4153).
pub const CC_CEC_ATTESTATION_REPORT_NOT_PRESENT: u32 = 0;
/// `NVML_CC_CEC_ATTESTATION_REPORT_PRESENT` (nvml.h:4154).
pub const CC_CEC_ATTESTATION_REPORT_PRESENT: u32 = 1;

/// `nvmlConfComputeGpuAttestationReport_t` (nvml.h:4158-4165), 12332
/// bytes. `nonce` is the one input field ("input: spdm supports 32 bytes
/// on nonce", nvml.h:4162); the others are outputs.
#[repr(C)]
#[derive(Clone, Debug)]
pub struct ConfComputeGpuAttestationReport {
    /// `unsigned int isCecAttestationReportPresent` (output).
    pub is_cec_attestation_report_present: c_uint,
    /// `unsigned int attestationReportSize` (output).
    pub attestation_report_size: c_uint,
    /// `unsigned int cecAttestationReportSize` (output).
    pub cec_attestation_report_size: c_uint,
    /// `unsigned char nonce[NVML_CC_GPU_CEC_NONCE_SIZE]` (input).
    pub nonce: [u8; CC_GPU_CEC_NONCE_SIZE],
    /// `unsigned char attestationReport[NVML_CC_GPU_ATTESTATION_REPORT_SIZE]` (output).
    pub attestation_report: [u8; CC_GPU_ATTESTATION_REPORT_SIZE],
    /// `unsigned char cecAttestationReport[NVML_CC_GPU_CEC_ATTESTATION_REPORT_SIZE]` (output).
    pub cec_attestation_report: [u8; CC_GPU_CEC_ATTESTATION_REPORT_SIZE],
}

impl ConfComputeGpuAttestationReport {
    /// Every byte zero, as nvml_client.cpp:318 and go-nvtrust's
    /// `nvml_handler.go:120` start from.
    #[must_use]
    pub const fn zeroed() -> Self {
        Self {
            is_cec_attestation_report_present: 0,
            attestation_report_size: 0,
            cec_attestation_report_size: 0,
            nonce: [0; CC_GPU_CEC_NONCE_SIZE],
            attestation_report: [0; CC_GPU_ATTESTATION_REPORT_SIZE],
            cec_attestation_report: [0; CC_GPU_CEC_ATTESTATION_REPORT_SIZE],
        }
    }
}

/// `nvmlInit_v2` (nvml.h:4450).
pub type NvmlInitV2 = unsafe extern "C" fn() -> ReturnCode;
/// `nvmlShutdown` (nvml.h:4500).
pub type NvmlShutdown = unsafe extern "C" fn() -> ReturnCode;
/// `nvmlErrorString` (nvml.h:4521): a static string, never freed.
pub type NvmlErrorString = unsafe extern "C" fn(ReturnCode) -> *const c_char;
/// `nvmlDeviceGetCount_v2` (nvml.h:5096).
pub type NvmlDeviceGetCountV2 = unsafe extern "C" fn(*mut c_uint) -> ReturnCode;
/// `nvmlDeviceGetHandleByIndex_v2` (nvml.h:5164).
pub type NvmlDeviceGetHandleByIndexV2 = unsafe extern "C" fn(c_uint, *mut NvmlDevice) -> ReturnCode;
/// `nvmlDeviceGetConfComputeGpuAttestationReport` (nvml.h:8636-8637).
pub type NvmlDeviceGetConfComputeGpuAttestationReport =
    unsafe extern "C" fn(NvmlDevice, *mut ConfComputeGpuAttestationReport) -> ReturnCode;
/// `nvmlDeviceGetConfComputeGpuCertificate` (nvml.h:8617-8618).
pub type NvmlDeviceGetConfComputeGpuCertificate =
    unsafe extern "C" fn(NvmlDevice, *mut ConfComputeGpuCertificate) -> ReturnCode;
/// `nvmlSystemGetConfComputeState` (nvml.h:8546).
pub type NvmlSystemGetConfComputeState = unsafe extern "C" fn(*mut ConfComputeSystemState) -> ReturnCode;
/// `nvmlSystemGetConfComputeGpusReadyState` (nvml.h:8581).
pub type NvmlSystemGetConfComputeGpusReadyState = unsafe extern "C" fn(*mut c_uint) -> ReturnCode;
/// `nvmlSystemSetConfComputeGpusReadyState` (nvml.h:8688).
pub type NvmlSystemSetConfComputeGpusReadyState = unsafe extern "C" fn(c_uint) -> ReturnCode;
/// `nvmlDeviceGetArchitecture` (nvml.h:9123), `nvmlDeviceArchitecture_t`
/// being an `unsigned int` (nvml.h:1791).
pub type NvmlDeviceGetArchitecture = unsafe extern "C" fn(NvmlDevice, *mut c_uint) -> ReturnCode;

/// The eleven symbols this crate resolves, in this order.
///
/// Every one is resolved before `nvmlInit_v2` is called, as NVIDIA's
/// `load_all_symbols` does (nvml_client.cpp:156-178): a library that lacks
/// one is refused before it is initialised.
pub const SYMBOLS: [&str; 11] = [
    "nvmlInit_v2",
    "nvmlShutdown",
    "nvmlErrorString",
    "nvmlDeviceGetCount_v2",
    "nvmlDeviceGetHandleByIndex_v2",
    "nvmlDeviceGetConfComputeGpuAttestationReport",
    "nvmlDeviceGetConfComputeGpuCertificate",
    "nvmlSystemGetConfComputeState",
    "nvmlSystemGetConfComputeGpusReadyState",
    "nvmlSystemSetConfComputeGpusReadyState",
    "nvmlDeviceGetArchitecture",
];
