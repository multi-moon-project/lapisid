# Profile store

Development boundary only: production profile_store must hold protected per-device data outside Windows-readable mappings. Required design: authenticated encryption/device binding, per-profile generation, provisioning audit, snapshot-duplication checks, deterministic corruption failure. Boot-time loader does not use synthetic JSON directly.

No physical serials, EK certificates, private keys or seed material are present in this repository. Host baseline output must stay outside this repository and under the lab access policy.
