# Build boundary

Repository saat ini belum menyediakan UEFI firmware image, Windows driver, installer atau hypervisor binary. Jangan mencoba menggunakan `clang -target ... -c` sebagai deployment artifact tanpa linker, ABI review dan test environment.

## Freestanding syntax check (host dengan Clang)

```sh
sh tools/compile-check.sh
```

Ini hanya compile-check C ke syntax AST target Windows x64, tidak menghasilkan executable, tidak menandatangani UEFI, tidak menginstal driver dan tidak menjalankan CPUID. Setelah toolchain bootable disiapkan gunakan header/ABI vendor yang tepat, whole-program warnings, debug symbols outside deployment, verified signing dan reproducible build metadata.

**Target runtime Windows/UEFI dan backend VT-x/AMD-V belum dibuat.** VMX/SVM stubs tidak memodifikasi `CR4.VMXE`, VMCS/VMCB, EFER/MSR atau EPT/NPT. `efi_main` sengaja mengembalikan gating error, bukan melanjutkan Windows. Tidak ada claim sleep/resume boot compatibility.

## Tooling untuk lab profile

Python 3.9–compatible code digunakan perangkat pengembangan. Schema comparison/certificate absence checker memakai standard library. Public-key generation dan validasi membutuhkan paket `cryptography` yang terinstal dan dipercaya oleh admin, hanya untuk memvalidasi material synthetic LAB. Kebutuhan ini tidak boleh dipaksa pada Windows collector yang PowerShell-native.

Validated public JSON tidak dapat menggantikan production profile_store yang authenticated dan device-bound. Jangan memasukkan private key production atau certificate host ke fixture umum.
