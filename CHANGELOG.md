# Changelog

## [2.9.1](https://github.com/MuzeenMir/sentinel/compare/v2.9.0...v2.9.1) (2027-01-02)


### Performance

* **deploy:** keep events, chains and idle libraries in less memory ([#197](https://github.com/MuzeenMir/sentinel/issues/197)) ([5645ef2](https://github.com/MuzeenMir/sentinel/commit/5645ef2696dc4f21710f7c5ec5d15f51ade85dcf))

## [2.9.0](https://github.com/MuzeenMir/sentinel/compare/v2.8.0...v2.9.0) (2027-01-01)


### Features

* **ai-engine:** see a file fetched from a bare address, run and deleted ([#194](https://github.com/MuzeenMir/sentinel/issues/194)) ([9097ed9](https://github.com/MuzeenMir/sentinel/commit/9097ed9dff0d3b67f7a9e43045743bae39cc2002))
* **console:** show what a freeze or block would hit before it is approved ([#195](https://github.com/MuzeenMir/sentinel/issues/195)) ([698a65d](https://github.com/MuzeenMir/sentinel/commit/698a65db065b89978412f0cc5f6008ce746cb406))

## [2.8.0](https://github.com/MuzeenMir/sentinel/compare/v2.7.0...v2.8.0) (2026-12-29)


### Features

* **ai-engine:** see a program copied over sftp, run and deleted in one login ([#191](https://github.com/MuzeenMir/sentinel/issues/191)) ([6141473](https://github.com/MuzeenMir/sentinel/commit/6141473b2a2e0e27a3e505f6ddb904ce4fd212b2))
* **deploy:** let doctor name services that keep crashing ([#190](https://github.com/MuzeenMir/sentinel/issues/190)) ([7827487](https://github.com/MuzeenMir/sentinel/commit/7827487f466fe551a8530d4cdad8795e3791ec18))


### Performance

* **deploy:** run one process per API service on a node ([#192](https://github.com/MuzeenMir/sentinel/issues/192)) ([5a86993](https://github.com/MuzeenMir/sentinel/commit/5a869932a3f6254ece5e0224a8db5170c791e193))

## [2.7.0](https://github.com/MuzeenMir/sentinel/compare/v2.6.0...v2.7.0) (2026-12-29)


### Features

* **ai-engine:** report what real bots did on the decoy unnoticed ([#188](https://github.com/MuzeenMir/sentinel/issues/188)) ([880ce84](https://github.com/MuzeenMir/sentinel/commit/880ce8452e1cbf24cc3d8d87716f3ca86cd523ac))

## [2.6.0](https://github.com/MuzeenMir/sentinel/compare/v2.5.4...v2.6.0) (2026-12-27)


### Features

* **ai-engine:** report whole kinds of attack that no rule covered ([#185](https://github.com/MuzeenMir/sentinel/issues/185)) ([c87e4a3](https://github.com/MuzeenMir/sentinel/commit/c87e4a3ab56b51c83c220ece769596087daf2791))

## [2.5.4](https://github.com/MuzeenMir/sentinel/compare/v2.5.3...v2.5.4) (2026-12-27)


### Bug Fixes

* **data-collector:** do not crash when the detector finishes meanwhile ([#182](https://github.com/MuzeenMir/sentinel/issues/182)) ([d9f42f1](https://github.com/MuzeenMir/sentinel/commit/d9f42f1e7bf2e362bda8165f21012c7d6c0c512d))

## [2.5.3](https://github.com/MuzeenMir/sentinel/compare/v2.5.2...v2.5.3) (2026-12-26)


### Bug Fixes

* **ai-engine:** no setuid alarm when Ubuntu rotates its boot log ([#180](https://github.com/MuzeenMir/sentinel/issues/180)) ([6257aa6](https://github.com/MuzeenMir/sentinel/commit/6257aa6e0615701b04947850ef80d8594f3077c9))

## [2.5.2](https://github.com/MuzeenMir/sentinel/compare/v2.5.1...v2.5.2) (2026-12-25)


### Bug Fixes

* no false alarm about lost events, and restores that can be cut off ([#176](https://github.com/MuzeenMir/sentinel/issues/176)) ([badaff8](https://github.com/MuzeenMir/sentinel/commit/badaff817b0c3d2fc43765e655935f21a08b187a))

## [2.5.1](https://github.com/MuzeenMir/sentinel/compare/v2.5.0...v2.5.1) (2026-12-25)


### Bug Fixes

* hidden arguments, unfinished events and unsafe restores ([#174](https://github.com/MuzeenMir/sentinel/issues/174)) ([0c98ebe](https://github.com/MuzeenMir/sentinel/commit/0c98ebe83b2cd5f723663aed6f30d7f9eb629c44))

## [2.5.0](https://github.com/MuzeenMir/sentinel/compare/v2.4.0...v2.5.0) (2026-12-25)


### Features

* **alert-service:** tell people when commands went unchecked ([#173](https://github.com/MuzeenMir/sentinel/issues/173)) ([7ea07b4](https://github.com/MuzeenMir/sentinel/commit/7ea07b46f25f9376f45b591bfa706252a3d9f5f6))
* **deploy:** say which version is installed ([#170](https://github.com/MuzeenMir/sentinel/issues/170)) ([203749e](https://github.com/MuzeenMir/sentinel/commit/203749e72ec6e09e28b2acc38d857f164056aafb))


### Bug Fixes

* see programs started by 32-bit programs, and on ARM ([#171](https://github.com/MuzeenMir/sentinel/issues/171)) ([9ce5e06](https://github.com/MuzeenMir/sentinel/commit/9ce5e062b104c8be140266fffa7cfb8b00fd5453))


### Performance

* **ai-engine:** read, store and acknowledge events in batches ([#169](https://github.com/MuzeenMir/sentinel/issues/169)) ([cf9c688](https://github.com/MuzeenMir/sentinel/commit/cf9c688b82c0d829b501925cbb5b3409ac1331c1))

## [2.4.0](https://github.com/MuzeenMir/sentinel/compare/v2.3.0...v2.4.0) (2026-12-25)


### Features

* **ai-engine:** delete old alerts after a time, if asked to ([#168](https://github.com/MuzeenMir/sentinel/issues/168)) ([9a8c323](https://github.com/MuzeenMir/sentinel/commit/9a8c323666f1d675e5bcf6f10040a4e34ece2497))
* **alert-service:** tell people when the host is no longer being watched ([#165](https://github.com/MuzeenMir/sentinel/issues/165)) ([8b831ed](https://github.com/MuzeenMir/sentinel/commit/8b831edf6e75f446519605943baebb132e50b337))
* **deploy:** back up and restore the node with one command each ([#166](https://github.com/MuzeenMir/sentinel/issues/166)) ([79ea5f8](https://github.com/MuzeenMir/sentinel/commit/79ea5f8bf1d6ee526a73d5f2302826b14ac66131))
* show what was run, and repeated alerts as one ([#164](https://github.com/MuzeenMir/sentinel/issues/164)) ([ad1e205](https://github.com/MuzeenMir/sentinel/commit/ad1e205bf0ec69e5878dd68af19da616e46113cf))

## [2.3.0](https://github.com/MuzeenMir/sentinel/compare/v2.2.0...v2.3.0) (2026-12-25)


### Features

* **alert-service:** announce attack chains, also those without an alert ([#158](https://github.com/MuzeenMir/sentinel/issues/158)) ([bad7bb1](https://github.com/MuzeenMir/sentinel/commit/bad7bb1e3fd26b5f8071fa48563781b701d8046b))
* let an admin say that activity is expected ([#161](https://github.com/MuzeenMir/sentinel/issues/161)) ([531a4b9](https://github.com/MuzeenMir/sentinel/commit/531a4b9a74a08c9637849f8ed2648503899097ab))


### Bug Fixes

* **deploy:** install on Debian, and test clean hosts with a reboot ([#157](https://github.com/MuzeenMir/sentinel/issues/157)) ([0b9b303](https://github.com/MuzeenMir/sentinel/commit/0b9b30382b29f747d690d000e2a69e8005568d72))
* let auditors read the audit log and drop settings nobody used ([#159](https://github.com/MuzeenMir/sentinel/issues/159)) ([532aa86](https://github.com/MuzeenMir/sentinel/commit/532aa860f2f3dba7664557c50ab5eeef8e13dde0))


### Performance

* **ai-engine:** stop the chain worker from using a whole core ([#162](https://github.com/MuzeenMir/sentinel/issues/162)) ([1a4d0ae](https://github.com/MuzeenMir/sentinel/commit/1a4d0ae081d9ef4747ec930579bb67a9bcf35635))
* **llm-gateway:** explain alerts in half the time, newest first ([#163](https://github.com/MuzeenMir/sentinel/issues/163)) ([b1dd4c5](https://github.com/MuzeenMir/sentinel/commit/b1dd4c58862b74d924413fe4c0039e72c1dff2bd))

## [2.2.0](https://github.com/MuzeenMir/sentinel/compare/v2.1.0...v2.2.0) (2026-12-25)


### Features

* **alert-service:** encrypt stored integrations ([#155](https://github.com/MuzeenMir/sentinel/issues/155)) ([11580f4](https://github.com/MuzeenMir/sentinel/commit/11580f49a9c696a57af0c337fab6c23262bcd5e6))
* **alert-service:** send node alerts to chat, mail, SIEM and tickets ([#153](https://github.com/MuzeenMir/sentinel/issues/153)) ([3dfd16e](https://github.com/MuzeenMir/sentinel/commit/3dfd16eb9e9ea1174b21e08f8477c4d5a77e8ea8))


### Bug Fixes

* **alert-service:** accept posted alerts without optional fields ([#154](https://github.com/MuzeenMir/sentinel/issues/154)) ([e824d0a](https://github.com/MuzeenMir/sentinel/commit/e824d0a5eead4e704e643ec9b752944c6be26377))
* **console:** remove controls that do nothing and name the real host ([#151](https://github.com/MuzeenMir/sentinel/issues/151)) ([b293db0](https://github.com/MuzeenMir/sentinel/commit/b293db001e141e238148eab3f4bab539995e433c))

## [2.1.0](https://github.com/MuzeenMir/sentinel/compare/v2.0.0...v2.1.0) (2026-12-25)


### Features

* **console:** block an address by hand, and drop the policies page ([#150](https://github.com/MuzeenMir/sentinel/issues/150)) ([95e6727](https://github.com/MuzeenMir/sentinel/commit/95e6727c7883860a7a71a18872733ecfcbbea628))
* **console:** show this node's own alerts and hide pages it cannot serve ([#136](https://github.com/MuzeenMir/sentinel/issues/136)) ([59b94dc](https://github.com/MuzeenMir/sentinel/commit/59b94dc57138d1a241563384858cffa99c25ad15))

## [2.0.0](https://github.com/MuzeenMir/sentinel/compare/v1.14.2...v2.0.0) (2026-12-25)


### ⚠ BREAKING CHANGES

* **auth:** self-registration is gone. The first admin comes from ADMIN_USERNAME, ADMIN_EMAIL and ADMIN_PASSWORD, and further accounts are created by an admin.

### Features

* **analyzer:** correlate host commands into attack chains ([#129](https://github.com/MuzeenMir/sentinel/issues/129)) ([81f5bd5](https://github.com/MuzeenMir/sentinel/commit/81f5bd53c4fe145c8926d431d9664af1a7c28474))
* **deploy:** explain alerts offline, and propose containment without a model ([#132](https://github.com/MuzeenMir/sentinel/issues/132)) ([237104c](https://github.com/MuzeenMir/sentinel/commit/237104c3871d37f0d70e084ee07f7210547e2ad4))
* **deploy:** install, check and remove a node with one command ([#131](https://github.com/MuzeenMir/sentinel/issues/131)) ([68b1fcf](https://github.com/MuzeenMir/sentinel/commit/68b1fcfc04f23c6dab2223aa1d1066458eb0a7fa))
* **policy-orchestrator:** carry out approved containment on the host ([#130](https://github.com/MuzeenMir/sentinel/issues/130)) ([973eae8](https://github.com/MuzeenMir/sentinel/commit/973eae8aac3cfb3d94936aa49c9af07ae69a77c3))


### Bug Fixes

* **ai-engine:** keep alerting processes in large chains and name them for good ([#148](https://github.com/MuzeenMir/sentinel/issues/148)) ([94f391b](https://github.com/MuzeenMir/sentinel/commit/94f391bc58837fdf85cf29f0589d7b04a8679b68))
* **ai-engine:** recognise setuid in every spelling, and leave setgid directories alone ([#134](https://github.com/MuzeenMir/sentinel/issues/134)) ([61ab55f](https://github.com/MuzeenMir/sentinel/commit/61ab55fa037dbeef6c018ce39aba126cca215302))
* **auth:** close session, sign-in and ingestion gaps ([#139](https://github.com/MuzeenMir/sentinel/issues/139)) ([f6a6899](https://github.com/MuzeenMir/sentinel/commit/f6a689967f14c91fdb6539f309b0559a1e12f4dc))
* **auth:** restrict account creation to admins, repair CI gates and node reliability ([#128](https://github.com/MuzeenMir/sentinel/issues/128)) ([ee4898b](https://github.com/MuzeenMir/sentinel/commit/ee4898b6ed9814fb4087dd9fa5130f9276c32b73))
* **auth:** tie SSO sign-ins to a browser and give new users a tenant ([#144](https://github.com/MuzeenMir/sentinel/issues/144)) ([6f82e07](https://github.com/MuzeenMir/sentinel/commit/6f82e071689adf45aab1a62d921f12091edbe365))
* **console:** follow the gateway when its address changes ([#146](https://github.com/MuzeenMir/sentinel/issues/146)) ([6af3b59](https://github.com/MuzeenMir/sentinel/commit/6af3b5982dfd5e23fee3550e55780555cd4a032b))
* **data-collector:** read long command lines whole and resume after a stop ([#143](https://github.com/MuzeenMir/sentinel/issues/143)) ([ad148a2](https://github.com/MuzeenMir/sentinel/commit/ad148a275095d928562820e9170c1d0f172f8170))
* **llm-gateway:** read audit events from the audit log, for admins only ([#138](https://github.com/MuzeenMir/sentinel/issues/138)) ([5042f25](https://github.com/MuzeenMir/sentinel/commit/5042f2522efaf098d04946ae1c733e5b1c1be685))
* **policy-orchestrator:** make containment survive partial failures ([#140](https://github.com/MuzeenMir/sentinel/issues/140)) ([1f8da7f](https://github.com/MuzeenMir/sentinel/commit/1f8da7f6bc81713ec02a0311fe74470df24b89d4))
* **policy-orchestrator:** return the id of an auto-applied policy ([#141](https://github.com/MuzeenMir/sentinel/issues/141)) ([873b5c6](https://github.com/MuzeenMir/sentinel/commit/873b5c60d474e002e238f499c4db9a56958d5b26))


### Performance

* **ai-engine:** give the node detector its own small image ([#137](https://github.com/MuzeenMir/sentinel/issues/137)) ([56bea61](https://github.com/MuzeenMir/sentinel/commit/56bea61a34e0fcf84f2ad3166034f37627582f35))
* **deploy:** leave Prometheus and Grafana to the full stack ([#147](https://github.com/MuzeenMir/sentinel/issues/147)) ([d25d1df](https://github.com/MuzeenMir/sentinel/commit/d25d1dfff9267a380a30820561474d3920324661))


### Documentation

* match the documentation to the self-protecting node ([#135](https://github.com/MuzeenMir/sentinel/issues/135)) ([2fc4d81](https://github.com/MuzeenMir/sentinel/commit/2fc4d81c7c1a64c50bbcccdfe22ec0bb775e6868))

## [1.14.2](https://github.com/MuzeenMir/sentinel/compare/v1.14.1...v1.14.2) (2026-07-09)


### Bug Fixes

* **llm-gateway:** exclude expired proposals from the approval queue ([#126](https://github.com/MuzeenMir/sentinel/issues/126)) ([74fc724](https://github.com/MuzeenMir/sentinel/commit/74fc724076340c2ff7c69e45d289b7e4b21dff61))
* **llm-gateway:** retry transient triage errors with capped backoff ([#125](https://github.com/MuzeenMir/sentinel/issues/125)) ([b3430b3](https://github.com/MuzeenMir/sentinel/commit/b3430b3ab4be29febef5a7bbd5e605c96ea73f0d))

## [1.14.1](https://github.com/MuzeenMir/sentinel/compare/v1.14.0...v1.14.1) (2026-07-09)


### Bug Fixes

* **ai-engine:** correct octal parsing and path matching in detector rules ([#122](https://github.com/MuzeenMir/sentinel/issues/122)) ([4689a16](https://github.com/MuzeenMir/sentinel/commit/4689a162af83356c67cd8ef2842a17ffed6d76cd))

## [1.14.0](https://github.com/MuzeenMir/sentinel/compare/v1.13.0...v1.14.0) (2026-07-08)


### Features

* Month-2 offline spine — auto-triage worker, detector scenarios, approval queue ([#120](https://github.com/MuzeenMir/sentinel/issues/120)) ([6529fed](https://github.com/MuzeenMir/sentinel/commit/6529fed4a539a557bef6e13dd8048121393bb917))

## [1.13.0](https://github.com/MuzeenMir/sentinel/compare/v1.12.0...v1.13.0) (2026-07-07)


### Features

* **deploy:** add auditd ruleset for the node detection spine ([#118](https://github.com/MuzeenMir/sentinel/issues/118)) ([0b4dc65](https://github.com/MuzeenMir/sentinel/commit/0b4dc65613d57ba9007d59b50f05d81cef2857dd))


### Bug Fixes

* **ai-engine:** tolerate idle-stream redis read timeouts in node-consumer ([#115](https://github.com/MuzeenMir/sentinel/issues/115)) ([ee3b07b](https://github.com/MuzeenMir/sentinel/commit/ee3b07be861551895949b1309b44dd9132a67435))
* **docker:** make admin-console and enforcement-reaper healthchecks truthful ([#119](https://github.com/MuzeenMir/sentinel/issues/119)) ([fa4aef0](https://github.com/MuzeenMir/sentinel/commit/fa4aef00706f5ef5e988c3dc4414d51101cf8bed))
* **observability:** drop duplicate grafana datasource provisioning file ([#116](https://github.com/MuzeenMir/sentinel/issues/116)) ([d2d8087](https://github.com/MuzeenMir/sentinel/commit/d2d8087190e52e5359e927109138e375e9003f1d))

## [1.12.0](https://github.com/MuzeenMir/sentinel/compare/v1.11.0...v1.12.0) (2026-07-06)


### Features

* **deploy:** gate the legacy pipeline off the default node stack ([#113](https://github.com/MuzeenMir/sentinel/issues/113)) ([41ec85b](https://github.com/MuzeenMir/sentinel/commit/41ec85b92bebeb6a5a3e5d4a6d328edbd3a8dd36))

## [1.11.0](https://github.com/MuzeenMir/sentinel/compare/v1.10.0...v1.11.0) (2026-07-05)


### Features

* **node:** deploy the offline detection spine ([#110](https://github.com/MuzeenMir/sentinel/issues/110)) ([c87f062](https://github.com/MuzeenMir/sentinel/commit/c87f062c219103d2ae132d93cd6d4efd21dd4217))

## [1.10.0](https://github.com/MuzeenMir/sentinel/compare/v1.9.0...v1.10.0) (2026-07-05)


### Features

* compose the llm-gateway analyst — image fix, node_alerts read grant, GPU-ready local inference ([#108](https://github.com/MuzeenMir/sentinel/issues/108)) ([f2485ac](https://github.com/MuzeenMir/sentinel/commit/f2485ac5fd6890a71745f7d31ffe1fa12ff2e84d))


### Bug Fixes

* make the enforcement reaper actually run — import path + RLS role ([#107](https://github.com/MuzeenMir/sentinel/issues/107)) ([948f67a](https://github.com/MuzeenMir/sentinel/commit/948f67a8034d9326b7e07c9800bf39b4acbfc3cb))

## [1.9.0](https://github.com/MuzeenMir/sentinel/compare/v1.8.1...v1.9.0) (2026-07-03)


### Features

* **ai-engine:** reclaim stranded node events from the consumer group PEL ([#105](https://github.com/MuzeenMir/sentinel/issues/105)) ([4f5ea48](https://github.com/MuzeenMir/sentinel/commit/4f5ea484547f86ba2719f3f01a26a12ba050b0e7))
* **llm-gateway:** steer the analyst system prompt toward host/node triage ([#104](https://github.com/MuzeenMir/sentinel/issues/104)) ([2dbc878](https://github.com/MuzeenMir/sentinel/commit/2dbc878dbeae80f7db2afc7cedbcfce46e0a51c4))
* Month-1 offline-node detection spine (auditd -&gt; Redis -&gt; ai-engine -&gt; node_alerts) ([d60d1ff](https://github.com/MuzeenMir/sentinel/commit/d60d1ff289706441d39b4b7ff9cf0b6323791002))
* **policy-orchestrator:** reversible enforcement bridge + enforcement API ([#100](https://github.com/MuzeenMir/sentinel/issues/100)) ([a263f16](https://github.com/MuzeenMir/sentinel/commit/a263f16aeee1ab8e2f764234a87828d8d9f70632))


### Documentation

* **audit:** note D4 review-trail gap in the remediation closure ([#97](https://github.com/MuzeenMir/sentinel/issues/97)) ([8d92461](https://github.com/MuzeenMir/sentinel/commit/8d92461ed90a9d613cd89f988f3228ae259a33f5))

## [1.8.1](https://github.com/MuzeenMir/sentinel/compare/v1.8.0...v1.8.1) (2026-06-26)


### Documentation

* **adr:** ADR-022 — downgrade review-gate independence claim (Codex/Kai retired) ([#94](https://github.com/MuzeenMir/sentinel/issues/94)) ([685fc6a](https://github.com/MuzeenMir/sentinel/commit/685fc6ac4163e4ed1bd9603dfc692c8be007f6ab))
* record audit Wave A–D closure + Phase-1 next-steps roadmap ([#95](https://github.com/MuzeenMir/sentinel/issues/95)) ([098cc05](https://github.com/MuzeenMir/sentinel/commit/098cc05372de41d8e9a32c5a65eff71074365260))

## [1.8.0](https://github.com/MuzeenMir/sentinel/compare/v1.7.3...v1.8.0) (2026-06-26)


### Features

* **audit:** per-event audit hash chain (D4, SEC-08) ([#90](https://github.com/MuzeenMir/sentinel/issues/90)) ([503624b](https://github.com/MuzeenMir/sentinel/commit/503624b3d9a482ac6a09fd9519491cd07d617948))

## [1.7.3](https://github.com/MuzeenMir/sentinel/compare/v1.7.2...v1.7.3) (2026-06-24)


### Bug Fixes

* header-only JWTs + fail-closed secrets + conftest cleanup (Wave D) ([#84](https://github.com/MuzeenMir/sentinel/issues/84)) ([e886688](https://github.com/MuzeenMir/sentinel/commit/e886688b95d02b588f3455bea2bfcabbfbecb6f7))


### Documentation

* correct SSO secret encryption-at-rest claim (SEC-05) ([#87](https://github.com/MuzeenMir/sentinel/issues/87)) ([b0f4928](https://github.com/MuzeenMir/sentinel/commit/b0f4928ebaf29117d9379045e4a07da57b5a38a0))

## [1.7.2](https://github.com/MuzeenMir/sentinel/compare/v1.7.1...v1.7.2) (2026-06-21)


### Bug Fixes

* audit Wave A remediation — make advertised controls actually enforce ([#77](https://github.com/MuzeenMir/sentinel/issues/77)) ([4d90ce0](https://github.com/MuzeenMir/sentinel/commit/4d90ce0ddef91a2b785d900cb7b477d5d0b9149e))
* **frontend:** npm audit fix — clear high/moderate advisories (security gate) ([#81](https://github.com/MuzeenMir/sentinel/issues/81)) ([40fe1ec](https://github.com/MuzeenMir/sentinel/commit/40fe1eced3d4021ad838b21f30c2c40972500cd0))
* **policy-orchestrator:** admin-gate /policies/auto-apply (SEC-04) ([#79](https://github.com/MuzeenMir/sentinel/issues/79)) ([51373eb](https://github.com/MuzeenMir/sentinel/commit/51373eb896d2242482fb3616f52db20ecac090f4))


### Documentation

* add 2026-06-19 read-only code audit of main @ v1.7.1 ([#76](https://github.com/MuzeenMir/sentinel/issues/76)) ([fa78148](https://github.com/MuzeenMir/sentinel/commit/fa78148c9b4508bf14f4dfdf1b600f9cc20f339d))
* sync CLAUDE.md + readme to shipped reality at v1.7.1 (DOC-01..06, ARC-02/03) ([#78](https://github.com/MuzeenMir/sentinel/issues/78)) ([1d46085](https://github.com/MuzeenMir/sentinel/commit/1d4608590ab4d9ea8d1d9a25780f5180576e0e9f))

## [1.7.1](https://github.com/MuzeenMir/sentinel/compare/v1.7.0...v1.7.1) (2026-06-12)


### Bug Fixes

* **console:** pin app tsconfig types to stop implicit [@types](https://github.com/types) scan breaking Docker build ([#73](https://github.com/MuzeenMir/sentinel/issues/73)) ([55eaca1](https://github.com/MuzeenMir/sentinel/commit/55eaca1942afb6b7b017e629e4f444b01d346b7d))

## [1.7.0](https://github.com/MuzeenMir/sentinel/compare/v1.6.0...v1.7.0) (2026-06-12)


### Features

* **audit:** auditor-facing ledger verification — cosign-gated verifier + console verdict page (Plan CLAUDE C7) ([#71](https://github.com/MuzeenMir/sentinel/issues/71)) ([19be56f](https://github.com/MuzeenMir/sentinel/commit/19be56f91e3b5984411ec1cc7ac2f0bb462de692))
* **llm-gateway:** broaden red-team gate with jailbreak + tool-output poisoning (C3) ([#68](https://github.com/MuzeenMir/sentinel/issues/68)) ([be69234](https://github.com/MuzeenMir/sentinel/commit/be69234c2449cc422d3b0abc67db21a2aed36b07))
* **llm-gateway:** inference provider abstraction + local self-host adapter (Plan CLAUDE C1) ([#66](https://github.com/MuzeenMir/sentinel/issues/66)) ([9084196](https://github.com/MuzeenMir/sentinel/commit/90841968097dc53b94db2c38ef07ed93eb9bed92))
* **llm-gateway:** model-quality eval gate with published thresholds (C2) ([#67](https://github.com/MuzeenMir/sentinel/issues/67)) ([b9c9a35](https://github.com/MuzeenMir/sentinel/commit/b9c9a3535bbb99f337f331126827b74eb23983db))
* **llm-gateway:** per-tenant inference quota + token budget (Plan CLAUDE C5) ([#70](https://github.com/MuzeenMir/sentinel/issues/70)) ([63ee04b](https://github.com/MuzeenMir/sentinel/commit/63ee04b5b4946d43cc26d112917f785999b2fe08))
* **llm-gateway:** reject citations whose source content was mutated (C4) ([#69](https://github.com/MuzeenMir/sentinel/issues/69)) ([8b4fc73](https://github.com/MuzeenMir/sentinel/commit/8b4fc73a2204e859856047fe20c4b969d72ba1cf))

## [1.6.0](https://github.com/MuzeenMir/sentinel/compare/v1.5.0...v1.6.0) (2026-06-06)


### Features

* **llm-gateway:** LLM analyst copilot — grounded, propose-only (wedge [#2](https://github.com/MuzeenMir/sentinel/issues/2)) ([#56](https://github.com/MuzeenMir/sentinel/issues/56)) ([0fd0456](https://github.com/MuzeenMir/sentinel/commit/0fd0456956669b5c30277b85aef803e4c5927d3c))

## [1.5.0](https://github.com/MuzeenMir/sentinel/compare/v1.4.0...v1.5.0) (2026-06-06)


### Features

* **opa:** add Rego detection evaluation ([#57](https://github.com/MuzeenMir/sentinel/issues/57)) ([e1396b6](https://github.com/MuzeenMir/sentinel/commit/e1396b6706f41b9e6509d5a70e414aa996aef253))


### Bug Fixes

* **ci:** harden supply-chain SBOM and xdp image build ([#63](https://github.com/MuzeenMir/sentinel/issues/63)) ([94bd399](https://github.com/MuzeenMir/sentinel/commit/94bd399e60202aea7173af77c3d67c236a1f986a))


### Documentation

* **repo:** reframe two-person rule as honest independent review gate (ADR-011) ([#55](https://github.com/MuzeenMir/sentinel/issues/55)) ([2775549](https://github.com/MuzeenMir/sentinel/commit/2775549d3978447f28573a9836931ddce55e6c72))

## [1.4.0](https://github.com/MuzeenMir/sentinel/compare/v1.3.0...v1.4.0) (2026-06-05)


### Features

* **ai-engine:** add detection-as-code registry ([#52](https://github.com/MuzeenMir/sentinel/issues/52)) ([a76ea76](https://github.com/MuzeenMir/sentinel/commit/a76ea76023f997d27281869532f49e092453f169))
* **api-gateway:** port gateway runtime to FastAPI ([#58](https://github.com/MuzeenMir/sentinel/issues/58)) ([c4aaa23](https://github.com/MuzeenMir/sentinel/commit/c4aaa237d32a8b15cee138b693359da22387e109))
* **api-gateway:** proxy authenticated copilot requests ([#61](https://github.com/MuzeenMir/sentinel/issues/61)) ([70d2e13](https://github.com/MuzeenMir/sentinel/commit/70d2e1365b1f70a7110c152a093ebc92799654c3))
* **api-gateway:** remove Flask runtime dependencies ([#59](https://github.com/MuzeenMir/sentinel/issues/59)) ([bb871d1](https://github.com/MuzeenMir/sentinel/commit/bb871d154ecea70338192320f793d3f9b792ee5f))
* **auth-service:** encrypt MFA TOTP secrets at rest (T-027) ([#51](https://github.com/MuzeenMir/sentinel/issues/51)) ([2b52275](https://github.com/MuzeenMir/sentinel/commit/2b52275aa1d8fcbc9563a7608c6ee118323ace27))


### Bug Fixes

* **ci:** clear June security advisory drift ([#60](https://github.com/MuzeenMir/sentinel/issues/60)) ([5c5871e](https://github.com/MuzeenMir/sentinel/commit/5c5871e5a0a98981ba42f391479add4183ec92fd))

## [1.3.0](https://github.com/MuzeenMir/sentinel/compare/v1.2.0...v1.3.0) (2026-05-30)


### Features

* **audit:** tamper-evident audit ledger — Merkle roots + verifier (wedge [#3](https://github.com/MuzeenMir/sentinel/issues/3)) ([#48](https://github.com/MuzeenMir/sentinel/issues/48)) ([5ea62de](https://github.com/MuzeenMir/sentinel/commit/5ea62de990062e4ad0f934207f433c536a5f0625))
* **policy-orchestrator:** reversible enforcement — TTL auto-rollback (wedge [#1](https://github.com/MuzeenMir/sentinel/issues/1)) ([#49](https://github.com/MuzeenMir/sentinel/issues/49)) ([04eb11b](https://github.com/MuzeenMir/sentinel/commit/04eb11bd00947f69edfdce8892c92d930ea09499))

## [1.2.0](https://github.com/MuzeenMir/sentinel/compare/v1.1.3...v1.2.0) (2026-05-30)


### Features

* **audit:** migrate audit_log Redis -&gt; PostgreSQL (T-031) ([#46](https://github.com/MuzeenMir/sentinel/issues/46)) ([944cd31](https://github.com/MuzeenMir/sentinel/commit/944cd315582fff222675919f15b1334206cff35d))
* **lib-tenancy:** wire sentinel_app runtime role + per-tx SET LOCAL (T-028) ([#41](https://github.com/MuzeenMir/sentinel/issues/41)) ([f07f0be](https://github.com/MuzeenMir/sentinel/commit/f07f0be57d203e639c3ed43e75e34446c29758cf))


### Bug Fixes

* **ci:** repair security dast bootstrap ([#45](https://github.com/MuzeenMir/sentinel/issues/45)) ([00e27d0](https://github.com/MuzeenMir/sentinel/commit/00e27d0c8f3d073f9e80e80303a78fd48e232975))
* **ci:** retry cosign installer in sbom-images ([#43](https://github.com/MuzeenMir/sentinel/issues/43)) ([ef47cf2](https://github.com/MuzeenMir/sentinel/commit/ef47cf293eac03d0d1e5ddc60e7bc15c9072eac8))
* **repo:** allow audit scope ([#47](https://github.com/MuzeenMir/sentinel/issues/47)) ([7eea8ea](https://github.com/MuzeenMir/sentinel/commit/7eea8eaf5dfbdb88905ce718365cff946737feed))


### Documentation

* **repo:** flip T-028 closure status + clean dragon-scale CLAUDE.md ([#44](https://github.com/MuzeenMir/sentinel/issues/44)) ([05593b4](https://github.com/MuzeenMir/sentinel/commit/05593b479d482f6cefca66001e772488cc7f6746))

## [1.1.3](https://github.com/MuzeenMir/sentinel/compare/v1.1.2...v1.1.3) (2026-05-24)


### Documentation

* **repo:** add QUICKSTART.md covering Win11 + Ubuntu 24 ([#39](https://github.com/MuzeenMir/sentinel/issues/39)) ([2815ecb](https://github.com/MuzeenMir/sentinel/commit/2815ecb1773fe69cd9357a63b6e09478690ef95c))

## [1.1.2](https://github.com/MuzeenMir/sentinel/compare/v1.1.1...v1.1.2) (2026-05-24)


### Documentation

* **repo:** phase-0 polish — refresh CLAUDE.md, supersede drift audit ([#36](https://github.com/MuzeenMir/sentinel/issues/36)) ([de18c53](https://github.com/MuzeenMir/sentinel/commit/de18c53bd00cb675b2081bd15888a8ac433cccfa))

## [1.1.1](https://github.com/MuzeenMir/sentinel/compare/v1.1.0...v1.1.1) (2026-05-23)


### Bug Fixes

* **migrations:** create users/audit_log base tables in 20260417_001 (T-030) ([#33](https://github.com/MuzeenMir/sentinel/issues/33)) ([6085027](https://github.com/MuzeenMir/sentinel/commit/6085027ad5b5d23ed1a1290a6a37a3b13dfe53fa))


### Documentation

* **migrations:** flip phase-0 closure review to all-green; add 2026-05-23 addendum ([#35](https://github.com/MuzeenMir/sentinel/issues/35)) ([bc8313c](https://github.com/MuzeenMir/sentinel/commit/bc8313c2c875edd3fdb5366945e062d9b6befa91))

## [1.1.0](https://github.com/MuzeenMir/sentinel/compare/v1.0.1...v1.1.0) (2026-05-23)


### Features

* **migrations:** add 20260417_002 sso/scim/mfa migration ([#28](https://github.com/MuzeenMir/sentinel/issues/28)) ([b22fd0b](https://github.com/MuzeenMir/sentinel/commit/b22fd0b7b32bdb173fe56c68f386ebf1aaa8f672))
* **migrations:** add 20260417_003 RLS + audit append-only role ([#29](https://github.com/MuzeenMir/sentinel/issues/29)) ([f495ef0](https://github.com/MuzeenMir/sentinel/commit/f495ef01fb5ef076d5cf037e11e1fe945d0b2dc6))
* **migrations:** land 20260417 consolidation migration (no-op vs current state) ([#27](https://github.com/MuzeenMir/sentinel/issues/27)) ([2e27f87](https://github.com/MuzeenMir/sentinel/commit/2e27f8742eb1fe81a6c8357b0cee7d7b61aec5cb))


### Bug Fixes

* **api-gateway:** fail closed when INTERNAL_SERVICE_TOKEN is empty ([#21](https://github.com/MuzeenMir/sentinel/issues/21)) ([9277913](https://github.com/MuzeenMir/sentinel/commit/927791358ad76ef1d10c51f7f3242c7ed9b15678))
* **api-gateway:** forward auth header and strip token in gateway proxies ([#23](https://github.com/MuzeenMir/sentinel/issues/23)) ([fee13a0](https://github.com/MuzeenMir/sentinel/commit/fee13a0aeabd345852aa3f50f86d6c65ba5c37ee))
* **api-gateway:** replace wildcard cors with an explicit fail-fast allowlist ([#22](https://github.com/MuzeenMir/sentinel/issues/22)) ([6fedf20](https://github.com/MuzeenMir/sentinel/commit/6fedf200d8444db096c9e2894e662673540d8b17))
* **tests:** add fresh_db_check.sh + CASCADE tenant_id drop in 20260313 downgrade ([#30](https://github.com/MuzeenMir/sentinel/issues/30)) ([0cd41dd](https://github.com/MuzeenMir/sentinel/commit/0cd41dd342c517e8c0b55c6e0a8a63a6a6e061af))


### Documentation

* **repo:** repoint phase 0 baseline plan and refresh status ([#25](https://github.com/MuzeenMir/sentinel/issues/25)) ([a3f8fe9](https://github.com/MuzeenMir/sentinel/commit/a3f8fe993a7c918d30455cef998ba6d117a5a45b))
* **revamp:** adopt phase 0 closure review ([2277e18](https://github.com/MuzeenMir/sentinel/commit/2277e1834c24995b34b0476346e8d7e5c78f6929))

## [1.0.1](https://github.com/MuzeenMir/sentinel/compare/v1.0.0...v1.0.1) (2026-05-17)


### Bug Fixes

* **deps:** repair container startup ([380063e](https://github.com/MuzeenMir/sentinel/commit/380063e64164f24687e73b037863303e6a5bee1d))
* **xdp-collector:** build xdp flow artifact ([#17](https://github.com/MuzeenMir/sentinel/issues/17)) ([219373f](https://github.com/MuzeenMir/sentinel/commit/219373fec525a2ba5ca3dfa6ee6989502f27093d))
* **xdp-collector:** default xdp profile to bridge services ([#14](https://github.com/MuzeenMir/sentinel/issues/14)) ([195c147](https://github.com/MuzeenMir/sentinel/commit/195c147bbdd1e38640cb92c01dc1be51e925ddae))

## 1.0.0 (2026-05-16)


### Bug Fixes

* **ci:** add compose-required env vars to e2e and integration CI ([4143529](https://github.com/MuzeenMir/sentinel/commit/41435296b552d2903bc733e7436bf7c7f05828cb))
* **security:** harden auth gateway compose and agent install ([5ee2457](https://github.com/MuzeenMir/sentinel/commit/5ee2457f44119090d277164294b0c707b1f79df6))
