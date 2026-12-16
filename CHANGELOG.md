# Changelog

## [0.16.0](https://github.com/Jaws-Platform/worker/compare/v0.15.0...v0.16.0) (2026-12-16)


### Features

* **runtime:** bind isolated gpu guards to a single host boot ([#38](https://github.com/Jaws-Platform/worker/issues/38)) ([45ed2b3](https://github.com/Jaws-Platform/worker/commit/45ed2b3e8dfbf4c59194dea154c31f4d281bfd4c))

## [0.15.0](https://github.com/Jaws-Platform/worker/compare/v0.14.0...v0.15.0) (2026-12-15)


### Features

* **runtime:** verify gpu dispatch readiness and build separate linux host tools ([#36](https://github.com/Jaws-Platform/worker/issues/36)) ([4b55b47](https://github.com/Jaws-Platform/worker/commit/4b55b479b538848de3898cad32bbd43629c20e9e))

## [0.14.0](https://github.com/Jaws-Platform/worker/compare/v0.13.0...v0.14.0) (2026-12-15)


### ⚠ BREAKING CHANGES

* **runtime:** remove the ssm, promotion and canary modes ([#34](https://github.com/Jaws-Platform/worker/issues/34))

### Features

* **runtime:** remove the ssm, promotion and canary modes ([#34](https://github.com/Jaws-Platform/worker/issues/34)) ([e7aa84f](https://github.com/Jaws-Platform/worker/commit/e7aa84f268f7b90f0b33f55d1da26dcfac27a33b))

## [0.13.0](https://github.com/Jaws-Platform/worker/compare/v0.12.0...v0.13.0) (2026-12-14)


### Features

* **runtime:** bind the gpu guard channel to a single-use host ([#32](https://github.com/Jaws-Platform/worker/issues/32)) ([485eb0b](https://github.com/Jaws-Platform/worker/commit/485eb0b93abca57e1a46bc687e643e82231a288d))

## [0.12.0](https://github.com/Jaws-Platform/worker/compare/v0.11.0...v0.12.0) (2026-12-14)


### Features

* **runtime:** perform the steps of a release for beacon's engine ([#30](https://github.com/Jaws-Platform/worker/issues/30)) ([a55f349](https://github.com/Jaws-Platform/worker/commit/a55f349aca9fd43b90a5abb6c06fec9aff70540e))

## [0.11.0](https://github.com/Jaws-Platform/worker/compare/v0.10.0...v0.11.0) (2026-12-14)


### Features

* **runtime:** verify and execute managed gpu attempts with independent workload guards ([#28](https://github.com/Jaws-Platform/worker/issues/28)) ([6175159](https://github.com/Jaws-Platform/worker/commit/6175159eb3bb84e1453692aec84538f8e3ad63da))

## [0.10.0](https://github.com/Jaws-Platform/worker/compare/v0.9.0...v0.10.0) (2026-12-14)


### Features

* **runtime:** verify and reconcile bounded gpu jobs ([90407b6](https://github.com/Jaws-Platform/worker/commit/90407b6efc4be97d5f5704e388191d87fcabc13e))

## [0.9.0](https://github.com/Jaws-Platform/worker/compare/v0.8.0...v0.9.0) (2026-12-13)


### Features

* **runtime:** leave the offline smoke verdict to the host ([#24](https://github.com/Jaws-Platform/worker/issues/24)) ([e7b2c1a](https://github.com/Jaws-Platform/worker/commit/e7b2c1a2da7b26701b92ddd07197973ef6cf54b4))

## [0.8.0](https://github.com/Jaws-Platform/worker/compare/v0.7.1...v0.8.0) (2026-12-13)


### Features

* **runtime:** verify versioned GPU checkpoint and model artifacts ([24ba6ec](https://github.com/Jaws-Platform/worker/commit/24ba6ec21c2ce725ed8a7ddacdb4945416c33134))

## [0.7.1](https://github.com/Jaws-Platform/worker/compare/v0.7.0...v0.7.1) (2026-12-13)


### Bug Fixes

* **repo:** keep the worker declaration under .jaws and out of npm archives ([#20](https://github.com/Jaws-Platform/worker/issues/20)) ([87fea18](https://github.com/Jaws-Platform/worker/commit/87fea180c7e060814b6c2c844f582c7dfd75589d))

## [0.7.0](https://github.com/Jaws-Platform/worker/compare/v0.6.0...v0.7.0) (2026-12-12)


### Features

* **runtime:** validate versioned service routes on compilation and reload ([15fe392](https://github.com/Jaws-Platform/worker/commit/15fe39218e8a9271e4c7b306269a62d190ea3ed2))

## [0.6.0](https://github.com/Jaws-Platform/worker/compare/v0.5.0...v0.6.0) (2026-12-11)


### Features

* **runtime:** pass verified policy evidence to promotion runbooks ([#14](https://github.com/Jaws-Platform/worker/issues/14)) ([32a2ad6](https://github.com/Jaws-Platform/worker/commit/32a2ad6134a370c2f59b5fc9e7878ad2f6bcebb9))

## [0.5.0](https://github.com/Jaws-Platform/worker/compare/v0.4.0...v0.5.0) (2026-12-11)


### Features

* **runtime:** execute pinned promotion and recovery runbooks ([#11](https://github.com/Jaws-Platform/worker/issues/11)) ([03d3f3c](https://github.com/Jaws-Platform/worker/commit/03d3f3c4bc4020038515a9a6ad16c1d73dc8d7c0))


### Bug Fixes

* **runtime:** reconcile tagged automation start replies ([#13](https://github.com/Jaws-Platform/worker/issues/13)) ([c7aa27d](https://github.com/Jaws-Platform/worker/commit/c7aa27dbcb088593cd094cb63535c84cb9b5251a))

## [0.4.0](https://github.com/Jaws-Platform/worker/compare/v0.3.0...v0.4.0) (2026-12-11)


### Features

* **runtime:** qualify a private ssm deployment ([bac5a91](https://github.com/Jaws-Platform/worker/commit/bac5a91536c2c2e918837bcb05967a8a620e6900))

## [0.3.0](https://github.com/Jaws-Platform/worker/compare/v0.2.0...v0.3.0) (2026-12-09)


### Features

* **runtime:** execute one authorized private canary action ([10996d0](https://github.com/Jaws-Platform/worker/commit/10996d0ea9b8af5a9bb60251abd34344907f1b7c))

## [0.2.0](https://github.com/Jaws-Platform/worker/compare/v0.1.0...v0.2.0) (2026-12-07)


### Features

* **runtime:** add paused private beacon worker ([9fe9157](https://github.com/Jaws-Platform/worker/commit/9fe91571f2bf37771a270fae4e6c808e9856d2ff))

## 0.1.0 (2026-12-04)


### Features

* **runtime:** admit governed releases and run project workers ([3dd4f0e](https://github.com/Jaws-Platform/worker/commit/3dd4f0e32081b4ffe439aa34a39f7c0ba4a7bd8d))
