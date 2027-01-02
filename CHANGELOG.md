# Changelog

## [4.191.1](https://github.com/mctlhq/mctl-api/compare/4.191.0...4.191.1) (2027-01-02)


### Bug Fixes

* **alerts:** also retry a connection dropped before startup completes ([ed91e62](https://github.com/mctlhq/mctl-api/commit/ed91e62ccdb39047808cfae9bb158e51d493ca91))
* **alerts:** bound the whole connection phase, add no per-host timeout ([7280309](https://github.com/mctlhq/mctl-api/commit/7280309be8dfde7d82b98d0fa4a89f67506892e6))
* **alerts:** do not start a connection attempt after the retry window ([f874d6e](https://github.com/mctlhq/mctl-api/commit/f874d6ea23aa48d1ae7958ae75a4896438307ceb))
* **alerts:** judge every host, keep per-address timeouts, log no server text ([3aaaf35](https://github.com/mctlhq/mctl-api/commit/3aaaf35821eac2e02f56bfc1d10b0d5b3fa46f44))
* **alerts:** log connection retries with slog ([6de0e06](https://github.com/mctlhq/mctl-api/commit/6de0e064a3046b69b7ebbd9cf0c383e749085550))
* **alerts:** retry the migration's initial database connection ([95035dc](https://github.com/mctlhq/mctl-api/commit/95035dcd6d9b9798c544866f59095e0019b2b23f))
* **alerts:** retry the migration's initial database connection ([3d38990](https://github.com/mctlhq/mctl-api/commit/3d389903cbee8a5561d848062c2146f4473a0f3a))

## [4.191.0](https://github.com/mctlhq/mctl-api/compare/4.190.3...4.191.0) (2027-01-01)


### Features

* **api:** access log for authenticated requests and real client IP ([8473bd6](https://github.com/mctlhq/mctl-api/commit/8473bd68ba4a1f263221ea2cf3d22d9476bf54bc))


### Bug Fixes

* **api:** accept a zoned link-local peer as a trusted proxy ([76d7b12](https://github.com/mctlhq/mctl-api/commit/76d7b1265ea8801bcf185e644b944bcc2427f684))
* **api:** accept only cluster Service names as proxy hosts ([d81de09](https://github.com/mctlhq/mctl-api/commit/d81de09ba1efc9e246d500355e84250a7126daa0))
* **api:** bound registrations behind any declared proxy ([9241eba](https://github.com/mctlhq/mctl-api/commit/9241ebad6368d2ece213c079ab2e75749b6d557f))
* **api:** do not echo proxy settings, treat not found as unknown ([52a9f55](https://github.com/mctlhq/mctl-api/commit/52a9f557426c9b44b1a0f1dbd95648a8b7a9b01f))
* **api:** drop unconfirmed proxy addresses and catch a glued run token ([103866e](https://github.com/mctlhq/mctl-api/commit/103866e0cfb202a62d62ba95ed26f85626136376))
* **api:** judge proxy trust at one instant and stop at unreadable hops ([aa6a1e1](https://github.com/mctlhq/mctl-api/commit/aa6a1e1bc1d16f1415ebdf82343ffb43f862f1ec))
* **api:** keep an hourly client quota while a proxy name is unconfirmed ([32c5164](https://github.com/mctlhq/mctl-api/commit/32c51649f6ce332f74d83768f92396142bef85d8))
* **api:** log proxy names by position and one lookup failure message ([8bf5475](https://github.com/mctlhq/mctl-api/commit/8bf547507a8ece9619369b9bce8cd60e4cd3f865))
* **api:** never trust a link-local by name, label a token by its verifier ([7f0fb1d](https://github.com/mctlhq/mctl-api/commit/7f0fb1d7e75ac415d32605af066f7be5282bcdca))
* **api:** read a declared proxy from the raw settings, look up a name once ([c4ed564](https://github.com/mctlhq/mctl-api/commit/c4ed5646106f31aeff1ea2335259529397a6f1ff))
* **api:** read a mapped proxy address as IPv4, retry a not-found lookup ([653b909](https://github.com/mctlhq/mctl-api/commit/653b909428b911702cf4451757a917ddf7298740))
* **api:** report an invalid proxy setting as an error, not as no address ([52a12a0](https://github.com/mctlhq/mctl-api/commit/52a12a0d15d4b4a6a0fc7420fcef8b250fca0251))
* **api:** require a dot in a proxy host name ([094595a](https://github.com/mctlhq/mctl-api/commit/094595a96651db5c017ff3854394e53c56490e2c))
* **api:** say what an empty proxy lookup showed, not why ([ee23ab9](https://github.com/mctlhq/mctl-api/commit/ee23ab94a0107109a33121be1c863dc22b99a11f))
* **oauth:** bound registration metadata and record the caller ([a50c6e4](https://github.com/mctlhq/mctl-api/commit/a50c6e40b1954a04dcc61d2d0de542ff6c5f1677))
* **oauth:** bound registration metadata and record the caller ([f5651f0](https://github.com/mctlhq/mctl-api/commit/f5651f07854865eb5a9de19b706b329494894539))

## [4.190.3](https://github.com/mctlhq/mctl-api/compare/4.190.2...4.190.3) (2027-01-01)


### Bug Fixes

* **oauth:** limit new dynamic clients per hour, drop unused ones after a day ([919c29d](https://github.com/mctlhq/mctl-api/commit/919c29d0818423569815dde7f10d6cbf189feee6))

## [4.190.2](https://github.com/mctlhq/mctl-api/compare/4.190.1...4.190.2) (2026-12-31)


### Bug Fixes

* **alerts:** address cleanup and error handling lint failures ([9f53b91](https://github.com/mctlhq/mctl-api/commit/9f53b91956a4b90a866ee573ced61ac6e413e4a6))
* **alerts:** gate schema rollout with a Helm hook and preserve edits across duplicate alerts ([0c406c0](https://github.com/mctlhq/mctl-api/commit/0c406c0c376b0020c9123c8a4e10cd55e4f66a2d))
* **alerts:** isolate incident metadata writes and serialize schema migration ([bf7f692](https://github.com/mctlhq/mctl-api/commit/bf7f692f0131cb14a50036f5e1ebf4f374881d53))
* **alerts:** preserve evidence on metadata edits and serialize schema migration ([398a66f](https://github.com/mctlhq/mctl-api/commit/398a66ff579d24dc1e2443095d5c8bf7e73c9fd6))
* **incidents:** preserve existing triggers, isolate hook names and reject invalid text ([594c07c](https://github.com/mctlhq/mctl-api/commit/594c07c7338479925a652724365d41479909dc42))
* **incidents:** reject ambiguous metadata objects before binding fields ([a736776](https://github.com/mctlhq/mctl-api/commit/a7367760992c4a464b7fb0821adc8d399828b287))
* **incidents:** reject malformed resolve bodies and pin external migration images ([243d3da](https://github.com/mctlhq/mctl-api/commit/243d3da1d3152432ba89fdaf79a17e1f144bb32a))
* **incidents:** validate raw resolve bytes and handle legacy Helm values ([9f571ba](https://github.com/mctlhq/mctl-api/commit/9f571ba26b2760a6b3fef3e5c0368a7cbfb69a4d))
* **incidents:** verify writable revisions and validate Unicode metadata before decoding ([85f8f57](https://github.com/mctlhq/mctl-api/commit/85f8f5742dcf3f36437a8f38803274f305851f5c))

## [4.190.1](https://github.com/mctlhq/mctl-api/compare/4.190.0...4.190.1) (2026-12-26)


### Bug Fixes

* **oauth:** compare the CIMD callback host in its browser ASCII form ([a5b2389](https://github.com/mctlhq/mctl-api/commit/a5b238908da81c50f3751f9453bef9d65548b26a))
* **oauth:** refuse a CIMD callback whose host is not ASCII ([b8255f2](https://github.com/mctlhq/mctl-api/commit/b8255f2a71d3b3bb8c61ba5c9f811e9ba3f9cc6a))
* **oauth:** refuse Cloudflare's shared callback for CIMD clients ([c4a020f](https://github.com/mctlhq/mctl-api/commit/c4a020f938c049e9a5a47aee07457e0003edea7b))
* **oauth:** refuse Cloudflare's shared callback for CIMD clients ([b040e46](https://github.com/mctlhq/mctl-api/commit/b040e46bdc245d51bb7b97e999576aef5bfa8328))
* **tenants:** reserve the photos namespace name ([75fdcb8](https://github.com/mctlhq/mctl-api/commit/75fdcb8fa89001f613b90be60b841a8d42dac914))
* **tenants:** reserve the photos namespace name ([1e87279](https://github.com/mctlhq/mctl-api/commit/1e8727900ed1db3c400cdcdfa20c286d1c64867e))

## [4.190.0](https://github.com/mctlhq/mctl-api/compare/4.189.0...4.190.0) (2026-12-23)


### Features

* bind private proposal admission to a verified workflow and pod ([c7a160c](https://github.com/mctlhq/mctl-api/commit/c7a160c2e8e66077387092e544932fbe3ba6d1bc))
* bound and drain per-job source grant listeners ([56eb626](https://github.com/mctlhq/mctl-api/commit/56eb626d51492e8b36e8e05edf28220c6def4286))
* **streamline:** check installation policy against active tenant membership ([6e05451](https://github.com/mctlhq/mctl-api/commit/6e0545189cb6b5bfddd26eabdb3fa4d301d75d1c))
* **streamline:** isolate private membership authority and revocation lifecycle ([4f0d352](https://github.com/mctlhq/mctl-api/commit/4f0d3524d937e2623ade09c6c7d870b72212c6de))
* **streamline:** isolate private membership authority and revocation lifecycle ([64f89de](https://github.com/mctlhq/mctl-api/commit/64f89de0f311cd9839efddaa0f4634f703abbd98))
* **streamline:** validate explicit installation policy against tenant membership and linked identity ([9705b8b](https://github.com/mctlhq/mctl-api/commit/9705b8bea42a2dceb165830cc13014e10c6e0b6c))
* verify private launcher permits against Temporal execution history ([788dc29](https://github.com/mctlhq/mctl-api/commit/788dc299f879c79f9388546a2e61ebcb2bd03a68))


### Bug Fixes

* bind private implementation access to the dispatch run ([eaa5130](https://github.com/mctlhq/mctl-api/commit/eaa51300f0eb310d9ccabb3f70c02be612d92101))
* **gitops:** fetch the configured branch by its full ref ([83d0e12](https://github.com/mctlhq/mctl-api/commit/83d0e12e2d2fbf570dd3908f104460fcf33be8de))
* **gitops:** fetch the configured branch by its full ref ([ea3fd39](https://github.com/mctlhq/mctl-api/commit/ea3fd39ee8a3fe019477081055acfc9705310eb9))
* **gitops:** init the checkout on the configured branch ([d18f3e1](https://github.com/mctlhq/mctl-api/commit/d18f3e1de2317b168005f725adea68c61a99d1f1))
* **gitops:** require the fetched ref to be the branch itself ([05355c1](https://github.com/mctlhq/mctl-api/commit/05355c117e3e54840c4905c59bd10ab76511efde))
* **oauth:** harden stored authorization code validation ([b64c9c0](https://github.com/mctlhq/mctl-api/commit/b64c9c004bfed32db523baf5418e1d7161d7d571))
* park executions whose token links name a lost run grant ([8d6cba1](https://github.com/mctlhq/mctl-api/commit/8d6cba1b66964ff1da41f45abfed03c3b7c7c688))
* park private executions whose restored records imply lost ones ([7deeb6f](https://github.com/mctlhq/mctl-api/commit/7deeb6f83554d0462ca273fc52645c53d0ad78a6))
* reject private admission when a surviving token lacks job provenance ([73baac9](https://github.com/mctlhq/mctl-api/commit/73baac9d087d0aaba68b124d7ab5cbc5d9787e67))
* serialize ordinary issuance with private admission and pin first exchange ([dcbf22c](https://github.com/mctlhq/mctl-api/commit/dcbf22cde4a0e8c6e882ff6068c03423e3ba0d1a))
* serialize private dispatch with revocation and verify restored jobs ([ae2187f](https://github.com/mctlhq/mctl-api/commit/ae2187f9263233f24d5a878b1bb8a92ac6319ec6))
* **streamline:** avoid blocking authority requests on Git network operations ([4a05009](https://github.com/mctlhq/mctl-api/commit/4a05009a1f1eea9994b3cffcd5c217ffdb3a1030))
* **streamline:** close clone and identity gaps in the authority ([c5769be](https://github.com/mctlhq/mctl-api/commit/c5769be7a69843dbe3abaee4d028c88e77ba8bd2))
* **streamline:** fence interrupted Git updates until checkout succeeds ([ae9292d](https://github.com/mctlhq/mctl-api/commit/ae9292da0c09095d35483a12db89d13a693477a7))
* **streamline:** pin observed Git tips across interrupted transfers ([455a6a8](https://github.com/mctlhq/mctl-api/commit/455a6a8f3b64a85652318bc1d86ab24319bcd100))
* **streamline:** precompute scoped tenure and invalidate rolled back grants ([1f94465](https://github.com/mctlhq/mctl-api/commit/1f944652fd0d5cb725ee1d89b4ae14b68a3418d9))
* **streamline:** reject partial fetches and read membership freshness atomically ([a6c9123](https://github.com/mctlhq/mctl-api/commit/a6c9123255ce64292fdb13796bf6fb380e6428f0))
* **streamline:** reject unverifiable owner history without resetting grants ([8e68b0f](https://github.com/mctlhq/mctl-api/commit/8e68b0fcb6aef7c1c144b416d81d2b89269543d8))
* **streamline:** snapshot active identity and principal together and require an active installation ([311c50c](https://github.com/mctlhq/mctl-api/commit/311c50cc00f18205644f2e40f23050158d4061df))
* **streamline:** suspend grants before discovery and match the exact branch ref ([6fc85d6](https://github.com/mctlhq/mctl-api/commit/6fc85d60b7f4e10cbe6f3bdf2eb71334b81203d3))
* **streamline:** use canonical human kind and avoid copying identity records ([45fb618](https://github.com/mctlhq/mctl-api/commit/45fb6189ef9d52f56682e5a7ef6859154ce100aa))
* validate admission history across roles and require signing leaves ([971c099](https://github.com/mctlhq/mctl-api/commit/971c099e9f86caa8ba2f5ca5d072077f339237d6))
* verify reserved successors before admission and preserve intact job rotations ([f3e57df](https://github.com/mctlhq/mctl-api/commit/f3e57dff10e3505d7857a423700020bbd49a5473))

## [4.189.0](https://github.com/mctlhq/mctl-api/compare/4.188.0...4.189.0) (2026-12-14)


### Features

* **auth:** read-only tenant-bound dialogs-status principal ([379f8ad](https://github.com/mctlhq/mctl-api/commit/379f8ad103468aa7243934373926dd7e36229588))
* **auth:** read-only tenant-bound dialogs-status principal ([2e983a4](https://github.com/mctlhq/mctl-api/commit/2e983a40956da651ffaaec4bc8e369612c34ed42))


### Bug Fixes

* **auth:** a shared dialogs-status token refuses boot; no secrets in refusals ([2c85538](https://github.com/mctlhq/mctl-api/commit/2c85538d561fb7b162645a2104a5b0a7ee040eb3))
* **auth:** a whitespace-only dialogs-status token refuses boot ([56f78ef](https://github.com/mctlhq/mctl-api/commit/56f78ef3291ae782e1a32947d90ffd04c4be3412))
* **auth:** bounded token file read at boot; stricter dialogs-status e2e ([011c858](https://github.com/mctlhq/mctl-api/commit/011c858d62656b8122f56a0c47127306cd98f7bf))
* **auth:** dialogs-status boot errors never quote values; refuse spaced tokens ([2969c5d](https://github.com/mctlhq/mctl-api/commit/2969c5d89020f899014d1d90d8c1f6c8caa51bc7))
* **auth:** dialogs-status is never an admin; refuse an empty token file ([9af3a70](https://github.com/mctlhq/mctl-api/commit/9af3a70618ba7400a0c9a93c388e17a8aee95e76))
* **auth:** dialogs-status token must be visible ASCII; no path in file errors ([949b4a8](https://github.com/mctlhq/mctl-api/commit/949b4a8323f0cf3747a0c633dc735096835a665c))
* **auth:** open the token file without blocking, then check it ([80cc20e](https://github.com/mctlhq/mctl-api/commit/80cc20ed5aff69b83242d839f124d8cf3435a3c4))
* **auth:** refuse a blank token file; exact hidden-tool refusal in e2e ([5556b69](https://github.com/mctlhq/mctl-api/commit/5556b69119ff23b4d6af5c2c36a63bac0862b3ac))
* **auth:** refuse a token file that changes while read; exact e2e refusals ([af65bba](https://github.com/mctlhq/mctl-api/commit/af65bbadaa6ecb2533b409e5980dbc9c7dc9367e))
* **mcp:** dialogs-status service must be a service name, never echoed ([93a62ce](https://github.com/mctlhq/mctl-api/commit/93a62ce6fcebc6adf69a3e4dcc220c3247fd6f49))

## [4.188.0](https://github.com/mctlhq/mctl-api/compare/4.187.0...4.188.0) (2026-12-13)


### Features

* seal issue source bindings and decide private proposal versions atomically ([2dc1ab7](https://github.com/mctlhq/mctl-api/commit/2dc1ab7652719e275324d1cf71b27ae9f6b7369e))
* seal source bindings and store private proposal versions (D2, S2) ([c0f3a85](https://github.com/mctlhq/mctl-api/commit/c0f3a85a90a9b6d3ba5d24f9a62ced3b626c2a31))


### Bug Fixes

* account for surviving proposal and run-token links when admitting routes ([9b23195](https://github.com/mctlhq/mctl-api/commit/9b23195b76b7c64cf33affaabe6526a18feda0c1))
* authorize execution before proposal lookup and version checks ([c7d01f1](https://github.com/mctlhq/mctl-api/commit/c7d01f185b6a8fca0aad1d8ae263530235f24ea5))
* check deadlines after policy reload and preserve tombstoned execution history ([f4a2cbf](https://github.com/mctlhq/mctl-api/commit/f4a2cbfc6ff1ee7743ba02e8ab2c9e4cc11c69ef))
* check execution owners and follow restored lineage before routing ([de75ebb](https://github.com/mctlhq/mctl-api/commit/de75ebb817b5b55cb76d01ea17a94df769f470fb))
* check route evidence and attempt continuity before binding or attaching ([9350f64](https://github.com/mctlhq/mctl-api/commit/9350f6452a047df4479550d09a2fcce239e3807b))
* derive roots from execution history and block cross-linked dispositions ([27b9df6](https://github.com/mctlhq/mctl-api/commit/27b9df669becc5eadda0db578f330a26362709b3))
* enforce exclusive workflow attachments and signal outside database transactions ([a9de5fb](https://github.com/mctlhq/mctl-api/commit/a9de5fbb7b070bb5970b9251669a6bc6999eebea))
* enforce schema requirements on execution creation and lock first attempt at bind ([f4cac9d](https://github.com/mctlhq/mctl-api/commit/f4cac9d89c3539a55662ff9d4cbb7d1b489b108d))
* enforce strictly ordered grants across proposal versions ([eae9e18](https://github.com/mctlhq/mctl-api/commit/eae9e188a2ae9679771c903bb19b1cc2088e7b88))
* exclude public approvals from bound and tombstoned workflows ([7bfd0f8](https://github.com/mctlhq/mctl-api/commit/7bfd0f876b80de6d47bf195b4e715ca4b49b10df))
* gate private approval creation and retries on policy and verify archive continuity ([c1e81b3](https://github.com/mctlhq/mctl-api/commit/c1e81b37a4b20232c2c976b8d844b1e8b2a53a54))
* guard result delivery and serialize late attachments against clock and route races ([e989415](https://github.com/mctlhq/mctl-api/commit/e9894154b20bba049e0f3630e5f916cea99fa85a))
* isolate proposal executions and recheck token deadlines after locks ([4befbdf](https://github.com/mctlhq/mctl-api/commit/4befbdf8ab6c4eaead21bbf37e39865595b4b271))
* persist late public attachments and verify dedicated grant hashes ([9110d09](https://github.com/mctlhq/mctl-api/commit/9110d09c4ca85924150635ef49339b477ce4e3b0))
* persist public reservations across merged workflow histories ([1d49ae3](https://github.com/mctlhq/mctl-api/commit/1d49ae3424a45efaf463a0611790ca65a58c91b6))
* persist public workflow reservations before signal and require complete binding schema ([ac33c9b](https://github.com/mctlhq/mctl-api/commit/ac33c9b6bbe8978aa1c738d8b68892278a2ea0e4))
* preserve every valid UTF-8 byte and respect dedicated intent encodings ([9650166](https://github.com/mctlhq/mctl-api/commit/96501661acdcb8dd2ff173fdd84e43c1b4896e47))
* recheck sealed policy at private grant commit and idempotent replay ([0872035](https://github.com/mctlhq/mctl-api/commit/0872035e3ce0e29cb51d258b255941ef99ed90ae))
* recheck source grant expiry and preserve exact proposal bytes ([5fed145](https://github.com/mctlhq/mctl-api/commit/5fed14541e09b5f0b47a50293adb85138db81139))
* reconcile execution references before admitting private work ([bd3f45f](https://github.com/mctlhq/mctl-api/commit/bd3f45f90df81473cbddf284ddc06f0ad5dd7efe))
* reconcile pending grants and execution ownership after partial restores ([ef23f32](https://github.com/mctlhq/mctl-api/commit/ef23f32cb6abad3f94220d74da8a7ee7b0d30727))
* reconcile public and private route evidence across closed and late attachments ([20ea3c0](https://github.com/mctlhq/mctl-api/commit/20ea3c04bad4be84ccebc6d033321e15f95cb6a8))
* reconcile workflow event and request evidence before dispatch ([9d03087](https://github.com/mctlhq/mctl-api/commit/9d03087ee2560c2648649910526e1c6b83790d71))
* reject incomplete version and approval history before serving proposals ([d4199bf](https://github.com/mctlhq/mctl-api/commit/d4199bf430e54b4c541d927791ebae33666d3545))
* reject inconsistent provenance across the entire private workflow route ([14bf0fb](https://github.com/mctlhq/mctl-api/commit/14bf0fb9f3fd8f8f70374962df055e6d9e130ced))
* reject missing event identities and orphan public approval executions ([ff8d0d4](https://github.com/mctlhq/mctl-api/commit/ff8d0d4ec4e11443312ebf0da03c5c4c3136e2cb))
* reject superseded decisions and preserve issue repository paths ([edcfca6](https://github.com/mctlhq/mctl-api/commit/edcfca6839ec7ddd3ab9783eb384cb8668af41bb))
* revalidate source policy after uploads and before transaction commit ([89222d0](https://github.com/mctlhq/mctl-api/commit/89222d0b6d1324785038661ff4f7135d074fb571))
* serialize approval signalling with binding and retain schema guards through rollback ([2f1d495](https://github.com/mctlhq/mctl-api/commit/2f1d4954e6c87f8ab5941af4520781d94e56bc8c))
* **telemetry:** close caller-controlled paths before trace export ([0990e5c](https://github.com/mctlhq/mctl-api/commit/0990e5ced02b80c59c3cb509d45c3db3e6b854bf))
* **telemetry:** drop tracestate and unlisted span attributes ([55b2868](https://github.com/mctlhq/mctl-api/commit/55b2868b21bfe099b82464ecc999632babe3797a))
* **telemetry:** filter every span route and drop the Getenv override ([5058c98](https://github.com/mctlhq/mctl-api/commit/5058c9824e3cb2f3916f4450458ca59f6e15a42e))
* **telemetry:** limit caller input before trace export is enabled ([af9731c](https://github.com/mctlhq/mctl-api/commit/af9731cbbd280cd50cd59c5aeb7f5651cfde5126))
* timestamp private approval requests after validation under both locks ([4ec9f0f](https://github.com/mctlhq/mctl-api/commit/4ec9f0f55584116f1cf92f1c7bbd802d966ec1b1))
* use the same linked intent checks for binding discovery and history ([0ef0ee0](https://github.com/mctlhq/mctl-api/commit/0ef0ee0e03a98c6c6235ee5201dd659a98f21326))
* validate execution lineage and event order for both approval routes ([3de5cab](https://github.com/mctlhq/mctl-api/commit/3de5cab855b486529bc8e76cfc9ee2286954610a))
* validate linked intent before classifying private grants and pin decision time ([fd61ab7](https://github.com/mctlhq/mctl-api/commit/fd61ab7135be35731af775ad0005711f108bb053))
* validate private grants at creation and reject an archived live head ([ba103d1](https://github.com/mctlhq/mctl-api/commit/ba103d103e2962c645c2ca4b1eee39c0a51c2ec8))
* validate public grant execution before inserting an approval ([5edc26f](https://github.com/mctlhq/mctl-api/commit/5edc26fefedbe2a651334c530db8a8cabc0f3600))
* verify complete history and attempt continuity before approval ([c5767a7](https://github.com/mctlhq/mctl-api/commit/c5767a7e1a8a05712dc6e34f08b6e0f3bd061f3c))
* verify linked grant intent and decision authority and allow revoke retries ([c3b56dc](https://github.com/mctlhq/mctl-api/commit/c3b56dcc3049bb8f4f400efca5cd7bd8000915ff))
* verify live head bytes and sealed identity before declaring absence ([3fe715b](https://github.com/mctlhq/mctl-api/commit/3fe715b900bb06f00ae96048f49b6ab979fadd49))
* verify pre-migration item grants and execution roots ([2501d5a](https://github.com/mctlhq/mctl-api/commit/2501d5a5c5b4db913cb00ee60cc403f28c509aee))
* verify runs before binding discovery and validate retention targets ([3da694f](https://github.com/mctlhq/mctl-api/commit/3da694fdc536c207c1f95c2d383b254cab69286a))

## [4.187.0](https://github.com/mctlhq/mctl-api/compare/4.186.3...4.187.0) (2026-12-12)


### Features

* **agents:** issue-1162-fix-devloop-a-cancelled-request-after-th ([471b70d](https://github.com/mctlhq/mctl-api/commit/471b70df97742ff6512c234623c7fa659438d153))
* **agents:** issue-1197-spike-commerce-creem-agentic-marketplace ([106b123](https://github.com/mctlhq/mctl-api/commit/106b123cef7a55892dff1c9c9f0d9afa180c9471))
* **agents:** issue-1197-spike-commerce-creem-agentic-marketplace ([a9c106a](https://github.com/mctlhq/mctl-api/commit/a9c106a6298d9896c8dabb072a68b8bc67cf0be4))
* **allowlist:** check provenance and baseline before dispatch ([43503d2](https://github.com/mctlhq/mctl-api/commit/43503d2ebee9cd438c1d6ec21978c340184f87b6))
* **allowlist:** require a separate pull-request token ([d28a888](https://github.com/mctlhq/mctl-api/commit/d28a8887dd9c1c38f5666d6be6bd1c0ca050bdce))
* **approvals:** decide a DevLoop from a link that names its content ([9c3f0c3](https://github.com/mctlhq/mctl-api/commit/9c3f0c3d31b0b089668aff0bdc367abd95d34283))
* **approvals:** decide a DevLoop from a link that names its content ([c334d9c](https://github.com/mctlhq/mctl-api/commit/c334d9c21a75bc2d7b806842fbbe349bad25691a))
* **devloop:** stage advisory proposal review in observe mode ([a990c18](https://github.com/mctlhq/mctl-api/commit/a990c185d769d13b949c3e9c2b7a70c578188bd4))
* **devloop:** stage advisory proposal review in observe mode ([909da92](https://github.com/mctlhq/mctl-api/commit/909da92f8ada48cc447235aec37c118d3ebfe487))
* **mcp:** propose portal allowlist changes behind an MFA grant ([114138a](https://github.com/mctlhq/mctl-api/commit/114138ab0ae3846060b2d8b9f6f986820de5a426))
* **oauth:** add a default-off bridge:read issuer policy ([0daf0c3](https://github.com/mctlhq/mctl-api/commit/0daf0c3c29c352caef5c8f311d0997d3b8a9e9a3))
* **oauth:** add a disabled-by-default bridge:read downstream policy ([e022026](https://github.com/mctlhq/mctl-api/commit/e0220266fe8986ff5386b2e8b34667a37ce4991d))
* **operations:** drop the image pin from the incidents operation ([c8ee01d](https://github.com/mctlhq/mctl-api/commit/c8ee01d0c7a591a13888524ce5e90c717d07fdbe))


### Bug Fixes

* **agents:** issue-1162-fix-devloop-a-cancelled-request-after-th ([3265c15](https://github.com/mctlhq/mctl-api/commit/3265c150234b44e8ff92033df1bf84e7133d52d4))
* **auth:** count GitHub tokens refused for unavailable principal authorization ([c37fe96](https://github.com/mctlhq/mctl-api/commit/c37fe96083b726b79b2ae7df768522f2b0a53bad))
* **auth:** refuse raw GitHub tokens for platform admins ([5a4be34](https://github.com/mctlhq/mctl-api/commit/5a4be3405beeda46df19e947e3bdd5e602fedcfb))
* **auth:** refuse raw GitHub tokens for platform admins ([dc8f2ca](https://github.com/mctlhq/mctl-api/commit/dc8f2ca63f83663db2f5080a969f58fa4fca49db))
* **deps:** patch Go and library vulnerabilities reported by govulncheck ([1cca511](https://github.com/mctlhq/mctl-api/commit/1cca511df9a50306365115cf1bc211bfa53802f6))
* **deps:** patch Go and library vulnerabilities reported by govulncheck ([a700d58](https://github.com/mctlhq/mctl-api/commit/a700d58ad01823e03ac7a3fdcf9b02751ec98413))
* **devloop:** bound advisory planner GitHub traffic ([04b97fa](https://github.com/mctlhq/mctl-api/commit/04b97fa10ecc4984a5b0ff91987d702332d966fc))
* **devloop:** preflight anonymous review budget ([7f69647](https://github.com/mctlhq/mctl-api/commit/7f69647c4d1702ce05a9e3c02246c380926e18ed))
* **devloop:** skip planner work when the GitHub budget is spent ([6fd00d1](https://github.com/mctlhq/mctl-api/commit/6fd00d147d51864096adf34dbe964494a59bd6de))
* **glovo:** replay a concurrent same-key order create ([fbfae55](https://github.com/mctlhq/mctl-api/commit/fbfae5592e247b2549c38a5189e816c00fa6d30d))
* **glovo:** replay a concurrent same-key order create ([b346b04](https://github.com/mctlhq/mctl-api/commit/b346b04c73700a9361d6102d73bba66d6aca4b6f))
* **mcp:** keep retired stats view URIs readable ([9071578](https://github.com/mctlhq/mctl-api/commit/90715785b107ffee44543b553cc826c2a21a461f))
* **mcp:** keep retired stats view URIs readable ([68f7355](https://github.com/mctlhq/mctl-api/commit/68f7355d9f9d51e4c4cf34ad89de02374a1246d0)), closes [#1189](https://github.com/mctlhq/mctl-api/issues/1189)
* **oauth:** bind bridge:read to the grant, not the current policy ([b7e3dd4](https://github.com/mctlhq/mctl-api/commit/b7e3dd44fd7cd44a3897fe91020b6e3c1ce5327a))
* **oauth:** harden the conditional code take ([2db7e9b](https://github.com/mctlhq/mctl-api/commit/2db7e9b1bdb63ee416e928501037a9e95a97e712))
* **oauth:** keep a Bridge code when only its scope is refused ([330e9f9](https://github.com/mctlhq/mctl-api/commit/330e9f927618e2e20dbd2a65eb744f1bf7e8a2a1))
* **oauth:** keep legacy scope handling and Bridge sessions intact ([c4a3a55](https://github.com/mctlhq/mctl-api/commit/c4a3a556dda263c76963857ef76015400a89dab7))
* **oauth:** record and recheck the Bridge scope at consent ([1a973d2](https://github.com/mctlhq/mctl-api/commit/1a973d2755f95d05e7fc8bfdaf86a41be4eed2cf))
* **oauth:** report the bound scope from the issuer ([d513f50](https://github.com/mctlhq/mctl-api/commit/d513f509c5c4935a12efd60a4dba04a371db522a))
* **ui:** readable requester and expiry on the approval pages ([8bdc994](https://github.com/mctlhq/mctl-api/commit/8bdc994d2368cd6141aa53c24fcdb28505271a0c))
* **ui:** readable requester and expiry on the approval pages ([a037696](https://github.com/mctlhq/mctl-api/commit/a037696e30f6d9c478333d7c0be68d98eefcbcb7)), closes [#1132](https://github.com/mctlhq/mctl-api/issues/1132)

## [4.186.3](https://github.com/mctlhq/mctl-api/compare/4.186.2...4.186.3) (2026-12-06)


### Bug Fixes

* **alerts:** implement pgx.Rows TypeMap in the evidence test fake ([174cbae](https://github.com/mctlhq/mctl-api/commit/174cbae2b37b0833b9a0f389aa9b6bae3447fdd2))
* **collab:** close the socket of a connection whose commit failed ([0e56f30](https://github.com/mctlhq/mctl-api/commit/0e56f30223da683caeefa023a59d4757de240bfa))
* **collab:** close the socket of a connection whose rollback failed ([5cb1e51](https://github.com/mctlhq/mctl-api/commit/5cb1e51ead7a34cdb9a95ae93c9e48775b2ec029))
* **dburl:** decide TLS on the settings pgx 5.11 reads ([a2afd17](https://github.com/mctlhq/mctl-api/commit/a2afd172408af709d617c9ab49f67dbb0c64d0f3))
* **dburl:** keep URI query values intact for pgx 5.11 ([498688c](https://github.com/mctlhq/mctl-api/commit/498688c095a7a86e256a1f775c70976564e9c1ba))
* **dburl:** refuse output pgx would read in another form ([10a3466](https://github.com/mctlhq/mctl-api/commit/10a3466df66ad3efc3eb41907b550f9e3ea677ac))
* **deps:** bump pgx to 5.13.0 ([682b736](https://github.com/mctlhq/mctl-api/commit/682b7363917c1dba9c8d894759b58c094414df5b))
* **deps:** bump pgx to 5.13.0 with the 5.11 adaptations ([b1e34b3](https://github.com/mctlhq/mctl-api/commit/b1e34b3a133d016be799085353c88291dcfc7d28))

## [4.186.2](https://github.com/mctlhq/mctl-api/compare/4.186.1...4.186.2) (2026-12-05)


### Miscellaneous Chores

* **release:** record why 4.186.1 was never deployed ([b6ec1b1](https://github.com/mctlhq/mctl-api/commit/b6ec1b110c254f15d2fd0bf031972ceba854f496))

## [4.186.1](https://github.com/mctlhq/mctl-api/compare/4.186.0...4.186.1) (2026-12-05)


### Miscellaneous Chores

* **release:** record why 4.186.0 was never deployed ([9438697](https://github.com/mctlhq/mctl-api/commit/943869719eebbc59b67462cfa980f48088a28e5d))

## [4.186.0](https://github.com/mctlhq/mctl-api/compare/4.185.2...4.186.0) (2026-12-04)


### Features

* **collab:** add API seams for snapshot and inbox routes ([d98562d](https://github.com/mctlhq/mctl-api/commit/d98562df3d2e364e92702c6ed69ff4898802cbce))
* **collab:** add M2/M3 route and tool seams, harden Connect transport ([ba46189](https://github.com/mctlhq/mctl-api/commit/ba461898f2bc78467e5521243b92556ce933be18))
* **collab:** add published snapshot REST routes ([1119ec9](https://github.com/mctlhq/mctl-api/commit/1119ec924abe81bce63c458e62de9f0252c27132))
* **collab:** add snapshot and request types, refusals and ids ([3730f78](https://github.com/mctlhq/mctl-api/commit/3730f78e2b6f3d666c0fedb43812a6495e7ba7f0))
* **collab:** add snapshot digests, label rules and screening ([9a77faf](https://github.com/mctlhq/mctl-api/commit/9a77faf35d41be54b1fb10352e57b49eaf2b6fd9))
* **collab:** add snapshot digests, label rules and screening ([9c7cc72](https://github.com/mctlhq/mctl-api/commit/9c7cc72cf7ceaf9be2010f2235ca34a015d8651f))
* **collab:** add the fence and shared seams for Agent Connect M2/M3 ([ff2924a](https://github.com/mctlhq/mctl-api/commit/ff2924a7ab9e220fde80a2b80b36eaa14c38b0e3))
* **collab:** add the project-row fence and per-store operation gating ([93a7d90](https://github.com/mctlhq/mctl-api/commit/93a7d904b281aaa90c16bf418d02d535339b9cc0))
* **collab:** add the published snapshot reads ([fcb0f1b](https://github.com/mctlhq/mctl-api/commit/fcb0f1b29574619fc79a46bf59613ab28c0ab29b))
* **collab:** add the published snapshot REST routes ([fba0c24](https://github.com/mctlhq/mctl-api/commit/fba0c24a18b9a6bc2474e9b6d03bad6a8db13650))
* **collab:** add the published-snapshot Connect tools ([50f18db](https://github.com/mctlhq/mctl-api/commit/50f18dbb6c7f9bb119da0d7e64feb4fb0df47ec8))
* **collab:** add the published-snapshot Connect tools ([2b82733](https://github.com/mctlhq/mctl-api/commit/2b82733d237876a46afcdc12f13f78894bab8b16))
* **collab:** add the question inbox Connect tools ([bedb963](https://github.com/mctlhq/mctl-api/commit/bedb96382d8db4d07d2bb0205fdbffdf1bdcd107))
* **collab:** add the question inbox Connect tools ([d176706](https://github.com/mctlhq/mctl-api/commit/d176706047e957777c8bdbbed39a564958fbf8c6))
* **collab:** add the question inbox REST routes ([53ef071](https://github.com/mctlhq/mctl-api/commit/53ef0714a45983579107bcc63ab5da5594598246))
* **collab:** add the question inbox REST routes ([3bd4c06](https://github.com/mctlhq/mctl-api/commit/3bd4c0695b15cd67d8099afac694f52330859c51))
* **collab:** add the question inbox store ([71e3302](https://github.com/mctlhq/mctl-api/commit/71e3302806bd9c693ad3a212a08d19c56b425d56))
* **collab:** add the question inbox store ([4235f84](https://github.com/mctlhq/mctl-api/commit/4235f84c73a56e8c38350f50570190dad5496adb))
* **collab:** add the reply approval decide pages ([d752737](https://github.com/mctlhq/mctl-api/commit/d752737d91d87366b2a6511a98caebfcc09a8ed3))
* **collab:** add the reply approval decide pages ([ec1421e](https://github.com/mctlhq/mctl-api/commit/ec1421e315a807a9996a92b6653974bdf8d0e399))
* **collab:** add the reply approval store ([8c2f779](https://github.com/mctlhq/mctl-api/commit/8c2f779bc4b3d39666ec2aba5e8fba5f08d692e7))
* **collab:** add the reply approval store ([d10e9b7](https://github.com/mctlhq/mctl-api/commit/d10e9b7df2311f52e3ae1548968480b8e4fcffb3))
* **collab:** add the snapshot gate on the published snapshot tables ([3138dde](https://github.com/mctlhq/mctl-api/commit/3138ddebff69ac9f4070f1a6bad26b6d4a78b513))
* **collab:** add the snapshot publication decide page ([fee41e4](https://github.com/mctlhq/mctl-api/commit/fee41e47d55af21988397fc3455564928c0b0b03))
* **collab:** add the snapshot publication decide page ([cf2159e](https://github.com/mctlhq/mctl-api/commit/cf2159e16a6a62fc940897cca45a09cd571b05cc))
* **collab:** add the snapshot stage, publish and purge store ([fc77997](https://github.com/mctlhq/mctl-api/commit/fc77997c5939f13ba441ee54313e5dc6621df593))
* **collab:** add the snapshot stage, publish and purge store ([0db24a2](https://github.com/mctlhq/mctl-api/commit/0db24a2907b4c8076bf759b91c6c0527c068f2f0))
* **collab:** make the decide pages a set of page kinds ([e27cd8f](https://github.com/mctlhq/mctl-api/commit/e27cd8f25b30c1f4354b55ff3f529c9009c4ff7f))
* **collab:** make the M1 decide pages a set of page kinds ([4519ddd](https://github.com/mctlhq/mctl-api/commit/4519ddd22727a4fd11630dfc5006b0d7762b23e9))
* **collab:** mark blank code points and block headings ([ebaa49a](https://github.com/mctlhq/mctl-api/commit/ebaa49a7084ba5516adce25f5e58d6bad57f93d6))
* **collab:** read published snapshots under a fence ([0dd1165](https://github.com/mctlhq/mctl-api/commit/0dd1165ac75099d60dc9db408b08b98ab541dd47))
* **collab:** wire published snapshots behind COLLAB_SNAPSHOTS_ENABLED ([e1dc1d8](https://github.com/mctlhq/mctl-api/commit/e1dc1d834fbbab3b8d8d652777b98bf7fab4f08c))
* **collab:** wire published snapshots behind COLLAB_SNAPSHOTS_ENABLED ([9668708](https://github.com/mctlhq/mctl-api/commit/9668708e5f07a23b320ee2f8c662caa0251e02c3))
* **collab:** wire the question inbox behind COLLAB_INBOX_ENABLED ([b7e68c6](https://github.com/mctlhq/mctl-api/commit/b7e68c6fd8c8becf0c8fb158d6fa303d3f94d5c8))
* **collab:** wire the question inbox through the Connect seam ([a2c1b4e](https://github.com/mctlhq/mctl-api/commit/a2c1b4e7ef58a804f063e5bcfab827301713ca3f))
* **helm:** ship COLLAB_INBOX_ENABLED off ([f80eecf](https://github.com/mctlhq/mctl-api/commit/f80eecf10a2119332ec3961d19c0e878c746a2c1))


### Bug Fixes

* **api:** contain a panic of the cluster read of agent runs ([8fe2024](https://github.com/mctlhq/mctl-api/commit/8fe20249d47eb1766122cc36ba057b21cd547b47))
* **api:** read both agent-run histories at once, each bounded ([f02ce68](https://github.com/mctlhq/mctl-api/commit/f02ce68875ffafa601168db270e10eeb1e4e6397))
* **api:** reject a reply draft when its snapshot cannot be read ([dd51493](https://github.com/mctlhq/mctl-api/commit/dd51493062f99be3b2b9721a0a6daa9d1ca4c289))
* **api:** reject the shown draft when the page changed around it ([d1c71c8](https://github.com/mctlhq/mctl-api/commit/d1c71c8817941a0fd5d7109eaae352fd0be26709))
* **api:** show collaboration audit rows to participants only ([48c446f](https://github.com/mctlhq/mctl-api/commit/48c446f0c46536a5eddcee7046df9a0eb0c1dfef))
* **audit:** bound the list audit write and the feed query ([4923dce](https://github.com/mctlhq/mctl-api/commit/4923dce3797f003c4b36241301829ace0f1467b2))
* **audit:** keep hidden collab rows out of feeds, name owners on list ([8e26da6](https://github.com/mctlhq/mctl-api/commit/8e26da67a144e8a7f97d3855787715082f070883))
* **audit:** take no table lock at start on a complete audit table ([863b448](https://github.com/mctlhq/mctl-api/commit/863b448c22be70defb9ff9e74b493453011fef99))
* **collab:** ask the store for an operation without reading the database ([f277c34](https://github.com/mctlhq/mctl-api/commit/f277c34f6f113155368bec32d07ac52730533c46))
* **collab:** bound Connect /mcp body cost and answer time ([d9518b4](https://github.com/mctlhq/mctl-api/commit/d9518b4b611e1aec76da2aaaf2d8bcb172226e90))
* **collab:** bound snapshot body values and field name spelling ([0008753](https://github.com/mctlhq/mctl-api/commit/00087530f649b345ff08ad139dea96e699af6173))
* **collab:** bound snapshot reads and answer strangers before waiting ([f866abc](https://github.com/mctlhq/mctl-api/commit/f866abcc9896d914f6c8e94865bfff46b9125ca1))
* **collab:** bound transaction rollbacks and pin the fence rules ([35f6843](https://github.com/mctlhq/mctl-api/commit/35f6843d4878dafe876dbbba0fc44a02e257b9a0))
* **collab:** cap how long damaged rows keep content ([d0faa54](https://github.com/mctlhq/mctl-api/commit/d0faa54385e2fa3a129670283b9f6d803fc6f7e5))
* **collab:** check raw Connect /mcp bytes before any decoder ([15b1bec](https://github.com/mctlhq/mctl-api/commit/15b1bec1297d2209818619d55522dc4469c2bd1d))
* **collab:** check snapshot versions and drop dead list candidates ([3dd66ec](https://github.com/mctlhq/mctl-api/commit/3dd66ec2fd50d142a7728f35f1756cd94421d9c4))
* **collab:** close digest, screening and key gaps found in review ([75238b2](https://github.com/mctlhq/mctl-api/commit/75238b2fb8c1452ad1d20f89093b35ebd2386848))
* **collab:** close review gaps of the publication decide page ([87cc3f0](https://github.com/mctlhq/mctl-api/commit/87cc3f07e127fccd0e0d5861f0dda053332f676a))
* **collab:** close the findings of the inbox store review ([d5a991b](https://github.com/mctlhq/mctl-api/commit/d5a991ba5a4dea7f0dee55922100e580b01d831e))
* **collab:** close the second review of the publication page ([00803e3](https://github.com/mctlhq/mctl-api/commit/00803e360dd4a7f315b2604ab5e0ba0bb645a2d8))
* **collab:** decide a new ask again after the admission lock ([dc37960](https://github.com/mctlhq/mctl-api/commit/dc37960688b2f28908716de154551d358605b9a0))
* **collab:** decide a page kind only if it is still offered ([2b9098f](https://github.com/mctlhq/mctl-api/commit/2b9098fc6461baa6b1a36cd70ab60a0cc834c9ad))
* **collab:** decide a stored loss before a read that can fail ([bed2555](https://github.com/mctlhq/mctl-api/commit/bed2555f82f5711c4fd92dcacdcd364b727bba24))
* **collab:** decide again when marking listed requests ([4d39a60](https://github.com/mctlhq/mctl-api/commit/4d39a60aa7453497de0e4541056c1ed644c2994b))
* **collab:** do not retry a fence whose transaction may still be open ([53490ee](https://github.com/mctlhq/mctl-api/commit/53490eeff82d6dbd4289fda1739215a1c64e678d))
* **collab:** drop reads that ended and give each call one budget ([5f8437e](https://github.com/mctlhq/mctl-api/commit/5f8437ef81836d6ee0daddcb34443ebb7f863a66))
* **collab:** end snapshots set based and verify stage replays ([8ecb140](https://github.com/mctlhq/mctl-api/commit/8ecb140498a927dde70ba160fac8825a4d92d8bc))
* **collab:** give the inbox schema step its own lock ([f5d4b87](https://github.com/mctlhq/mctl-api/commit/f5d4b87b9317d579d1e777469fadd1efcca5db2d))
* **collab:** harden the reply page like the publication page ([346e478](https://github.com/mctlhq/mctl-api/commit/346e47895a6f8916615635085c17676d4f99b26e))
* **collab:** keep asks out while a running request is extended ([eba5c67](https://github.com/mctlhq/mctl-api/commit/eba5c670ec5068a5e7476e16c654e64a63d58202))
* **collab:** keep Connect up when the inbox schema step fails ([05fa8fc](https://github.com/mctlhq/mctl-api/commit/05fa8fcf633ee703d20ace31ba312a43f4d3a168))
* **collab:** keep decoder text out of stored audience errors ([e349928](https://github.com/mctlhq/mctl-api/commit/e349928d41b332027808a1bd21753e1885b6201c))
* **collab:** keep file reads and extra slots out of the fence ([063fb57](https://github.com/mctlhq/mctl-api/commit/063fb576b3479457ef990db5bd191284cde157cd))
* **collab:** keep released snapshot ids readable in the audit log ([c3d4101](https://github.com/mctlhq/mctl-api/commit/c3d41018e632885b0b5596d766f5ea081e4fd780))
* **collab:** keep snapshot reads out from under the admission lock ([92e4dde](https://github.com/mctlhq/mctl-api/commit/92e4ddef5d055d05acf75d67be5fe0cde96a066f))
* **collab:** keep the deferred rollback free of an ignored error ([081afe1](https://github.com/mctlhq/mctl-api/commit/081afe1672edf6c022d9b8d4075bf4067af2f1de))
* **collab:** keep the purges sound on bad clocks and stored times ([d5165c7](https://github.com/mctlhq/mctl-api/commit/d5165c7e2d8d7dca1dde977445e7940e0c27fc96))
* **collab:** keep the reply outcome out of events ([a2da421](https://github.com/mctlhq/mctl-api/commit/a2da42127a5a00f4d030e788ab4421e6db667c9a))
* **collab:** keep unshare and purge within the store call budget ([00a3a3a](https://github.com/mctlhq/mctl-api/commit/00a3a3a64da692d142ffd5ecd2758ca75487fe16))
* **collab:** load a missing owner role before the snapshot is read ([27113cc](https://github.com/mctlhq/mctl-api/commit/27113cc3e9c42c5ff9c29cdd7ddf8750eb01c8cc))
* **collab:** load the owner role only when a fence finds none ([128bd79](https://github.com/mctlhq/mctl-api/commit/128bd793a81b863ea0650f8f2f5a16033ca69e09))
* **collab:** mark title controls and say a busy sign-in is spent ([8a60719](https://github.com/mctlhq/mctl-api/commit/8a60719e5079801798544cc66bc90fc26b32b881))
* **collab:** name a refused operation on the grant decide page ([e0e5a6f](https://github.com/mctlhq/mctl-api/commit/e0e5a6f2762f4d27cdb37eebd35ba4960dd288df))
* **collab:** name the owner in snapshot search and read audit rows ([d9a32e4](https://github.com/mctlhq/mctl-api/commit/d9a32e484de094acb0028bd92aa966c204cd64f2))
* **collab:** name the pinned snapshot in the reply mismatch log ([e799db5](https://github.com/mctlhq/mctl-api/commit/e799db57d9a35a5c0efe8a0d453922b147a5cf1d))
* **collab:** purge archived requests while asking is off ([255a500](https://github.com/mctlhq/mctl-api/commit/255a500a024c5dff9cb7f0758733422648155878))
* **collab:** read rows that contradict their record as failed reads ([6dfc2f6](https://github.com/mctlhq/mctl-api/commit/6dfc2f6218df6d14eaa119c0481f1c3d5217ca2a))
* **collab:** recheck request releases and verify stored content ([12beac1](https://github.com/mctlhq/mctl-api/commit/12beac1376bcc35a877cd114b84cbaba710faf3c))
* **collab:** refuse a chain of three asks in every order ([9397bd2](https://github.com/mctlhq/mctl-api/commit/9397bd2ccbac2906fb857a7088d93df29dbef856))
* **collab:** refuse a preview citing lines its source lacks ([4da8e33](https://github.com/mctlhq/mctl-api/commit/4da8e33bcfd34b8ecfa096c6e533c8957bb5f3c7))
* **collab:** refuse misspelled fields and complete the inbox contract ([52e0a64](https://github.com/mctlhq/mctl-api/commit/52e0a64bfe348a5509d32039825d453e679a5e85))
* **collab:** refuse partial reply previews and unexpected answers ([85c6158](https://github.com/mctlhq/mctl-api/commit/85c6158510e6a61dac216b8076efc3767d44958c))
* **collab:** release nothing to the owner after a deadline ([dcf6ccc](https://github.com/mctlhq/mctl-api/commit/dcf6ccc2b5fe5f69bd4ac7f681aab4cb373e0656))
* **collab:** report a purge count that may be short ([dd67986](https://github.com/mctlhq/mctl-api/commit/dd679861c7dab4574394dbb730124f2a825509a1))
* **collab:** retry a fence only for a role that was not loaded ([bc304c1](https://github.com/mctlhq/mctl-api/commit/bc304c10c4f6fd8245798e6356b32eff6d421190))
* **collab:** retry the inbox schema step within the start budget ([983bd0a](https://github.com/mctlhq/mctl-api/commit/983bd0a2e055cddc5fbcee48c027a64e003155a3))
* **collab:** return optional record times in UTC ([7195ca7](https://github.com/mctlhq/mctl-api/commit/7195ca7de1c59af840ae253669bedd7a66004d5d))
* **collab:** say how a staged reply is recovered and read ([ae75303](https://github.com/mctlhq/mctl-api/commit/ae75303c43f47279c6024d1eb1d7788b67cf35d8))
* **collab:** say on the grant page when snapshots are off ([eb49444](https://github.com/mctlhq/mctl-api/commit/eb494443a0d1006cf593ff39de9795493f12a764))
* **collab:** tell clients operations and limits in tool schemas ([2cf3668](https://github.com/mctlhq/mctl-api/commit/2cf36688fa6e1b0777ea5290a6bca5fc9dee4fd7))
* **collab:** tell clients the accepted tool values and return UTC times ([90691e9](https://github.com/mctlhq/mctl-api/commit/90691e90479e1095abfc3c35237ec2f13e2c8bea))
* **collab:** verify the manifest before turning a reader away ([b96e1d2](https://github.com/mctlhq/mctl-api/commit/b96e1d200ab378a9c3dae23b5173224f7860d080))
* **collab:** void pinned requests in the manual snapshot delete ([5b92241](https://github.com/mctlhq/mctl-api/commit/5b922413c4d9e0b595786b282839cbe2fbd64492))
* **collab:** word a digest mismatch at decision time honestly ([56b71a3](https://github.com/mctlhq/mctl-api/commit/56b71a32e8456db9e2ff171d5673b345e7cb3398))
* **collab:** word the snapshot stage and search notes truthfully ([b784c68](https://github.com/mctlhq/mctl-api/commit/b784c684def489f8aefc168dd4a2adf579e669a1))
* **mcp:** bound Connect loopback calls and add feature seams ([c7e2aae](https://github.com/mctlhq/mctl-api/commit/c7e2aae71457aec951b630e2691ca019ade11e46))
* **mcp:** refuse a decide_url from any tool without a page ([4911a9c](https://github.com/mctlhq/mctl-api/commit/4911a9c80a198db2942bee4a1b1792b7209e1b76))
* **mcp:** show an unread run history instead of zero run counts ([7df87fa](https://github.com/mctlhq/mctl-api/commit/7df87fa72c518ae7e559e8794d300dc8cae0528f))

## [4.185.2](https://github.com/mctlhq/mctl-api/compare/4.185.1...4.185.2) (2026-12-03)


### Bug Fixes

* **collab:** mount the decide pages when COLLAB_UI_ENABLED is true ([4bb0d56](https://github.com/mctlhq/mctl-api/commit/4bb0d569684cc78ff472a11dd29149ae46d9581b))
* **collab:** mount the decide pages when COLLAB_UI_ENABLED is true ([7a0a895](https://github.com/mctlhq/mctl-api/commit/7a0a89583a15c92ae5efb2d3f7b228b7142dd1a3))

## [4.185.1](https://github.com/mctlhq/mctl-api/compare/4.185.0...4.185.1) (2026-12-03)


### Bug Fixes

* **collab:** an empty audit URL is never the same database ([90bc3d7](https://github.com/mctlhq/mctl-api/commit/90bc3d7d6efa314b325591b283d37f3ab3e7c1d0))
* **collab:** COLLAB_DB_URL must never fall back to AUDIT_DB_URL ([e9224c0](https://github.com/mctlhq/mctl-api/commit/e9224c073e6c3c26cff889dccf69d9349115f4c5))
* **collab:** compare the collab and audit databases as the driver reads them ([7900119](https://github.com/mctlhq/mctl-api/commit/7900119e803f36b05d51c5d25ee1593b66888a5a))
* **collab:** never fall back from COLLAB_DB_URL to AUDIT_DB_URL ([64ce2db](https://github.com/mctlhq/mctl-api/commit/64ce2db3379eee66bbc6a57f6df8d6d9b5f32df0))

## [4.185.0](https://github.com/mctlhq/mctl-api/compare/4.184.2...4.185.0) (2026-12-03)


### Features

* **agents:** issue-1235-feat-agent-connect-m1a-collaboration-sto ([3300c8f](https://github.com/mctlhq/mctl-api/commit/3300c8f1503198c1310641566dd5e04721448779))
* **agents:** issue-1235-feat-agent-connect-m1a-collaboration-sto ([981def4](https://github.com/mctlhq/mctl-api/commit/981def453e78baf03796b0b849536208789e0dd1))
* **agents:** issue-1236-feat-agent-connect-m1b-connect-endpoint ([ec91c2f](https://github.com/mctlhq/mctl-api/commit/ec91c2f529e7a5c073a65d5d498cb5028dc09ce7))
* **agents:** issue-1236-feat-agent-connect-m1b-connect-endpoint ([bbbe227](https://github.com/mctlhq/mctl-api/commit/bbbe227dd4ac87a88cc49c8ecbc6a145e85a0167))
* **agents:** issue-1237-feat-agent-connect-m1c-collaboration-res ([b639ab5](https://github.com/mctlhq/mctl-api/commit/b639ab567f0fcf72708bfe172baa6c5ee8e32a74))
* **agents:** issue-1237-feat-agent-connect-m1c-collaboration-res ([f2ae0f9](https://github.com/mctlhq/mctl-api/commit/f2ae0f977663c9c749a1354a54fffc827c1bbc97))
* **agents:** issue-1238-feat-agent-connect-m1d-trusted-decide-pa ([fdc30b1](https://github.com/mctlhq/mctl-api/commit/fdc30b194efa1787fd746fe6a3e719600adace80))
* **agents:** issue-1238-feat-agent-connect-m1d-trusted-decide-pa ([72c2d0e](https://github.com/mctlhq/mctl-api/commit/72c2d0e82efabf1f6feb0ef5914ad32eef4b2aef))
* **agents:** issue-1239-feat-agent-connect-m1e1-eleven-mcp-tools ([f9c9420](https://github.com/mctlhq/mctl-api/commit/f9c94200b19bcd7d6a5984a04940eb87601aaa67))
* **agents:** issue-1239-feat-agent-connect-m1e1-eleven-mcp-tools ([d4cee99](https://github.com/mctlhq/mctl-api/commit/d4cee99748895f41d0d624ebea2cd04bafa471f6))
* **agents:** issue-1245-feat-agent-connect-m1e2-wiring-readiness ([ba37313](https://github.com/mctlhq/mctl-api/commit/ba37313da925e22d4bd495ab6224c95959d20b5c))
* **agents:** issue-1245-feat-agent-connect-m1e2-wiring-readiness ([ff91c25](https://github.com/mctlhq/mctl-api/commit/ff91c250c929d98bb37d966b4e144656eda5bf85))


### Bug Fixes

* **collab:** avoid int to int32 conversion in test (gosec G115) ([aea3221](https://github.com/mctlhq/mctl-api/commit/aea3221c7632028bf9c3e8688b32b54700c833dd))
* **collab:** classify cross-project idempotency races, hide archive state from wrong signers ([aa2dbea](https://github.com/mctlhq/mctl-api/commit/aa2dbea2590372333b61982daf258c7f41110f16))
* **collab:** correct two PG test expectations and close stale-invitation reinstatement ([4af6163](https://github.com/mctlhq/mctl-api/commit/4af616390c05337202e3a2588596dd771f9fb077))
* **collab:** idempotency race classification and archive-state disclosure ([e97d9c6](https://github.com/mctlhq/mctl-api/commit/e97d9c6b958198afcd61ca173499c5b6062c1298))
* **collab:** satisfy lint (unlambda, ineffassign, De Morgan) ([8f71733](https://github.com/mctlhq/mctl-api/commit/8f717338460c87bd432f39dd0ad0f311553c4ee8))
* **connect:** do not count loopback in the Connect per-IP limit, cover foreign tokens, satisfy gosec ([79d0f15](https://github.com/mctlhq/mctl-api/commit/79d0f15c961297b886717757ef947d97905078ec))
* **make:** run the collaboration store tests in test-collab-e2e ([0ac56a8](https://github.com/mctlhq/mctl-api/commit/0ac56a8a24867c25acb091b179efd20830abcfb8))
* **mcp:** pin decide_url to one record page and repeat the must-open note ([264088f](https://github.com/mctlhq/mctl-api/commit/264088f6c41949012a1f13082180991be9983391))

## [4.184.2](https://github.com/mctlhq/mctl-api/compare/4.184.1...4.184.2) (2026-11-29)


### Bug Fixes

* **glovo:** confirm before withdrawing an access request ([dd5cf7c](https://github.com/mctlhq/mctl-api/commit/dd5cf7caa0e88c63743ed9b6526382d82dd54024))
* **glovo:** confirm before withdrawing an access request ([a4fe513](https://github.com/mctlhq/mctl-api/commit/a4fe51335bba2fbf02e21e3cb19927630a45e7f0))

## [4.184.1](https://github.com/mctlhq/mctl-api/compare/4.184.0...4.184.1) (2026-11-29)


### Miscellaneous Chores

* **oauth:** note the boot requirement of enforce mode ([d63edeb](https://github.com/mctlhq/mctl-api/commit/d63edeb1c5f9e843f39ef3d627dd6b42d9a54f66))

## [4.184.0](https://github.com/mctlhq/mctl-api/compare/4.183.1...4.184.0) (2026-11-29)


### Features

* **oauth:** enforce Google-only sign-in on the Glovo resources ([1a96348](https://github.com/mctlhq/mctl-api/commit/1a96348cb0f52429ba7e2111485a9ebdca7069a9))
* **oauth:** enforce Google-only sign-in on the Glovo resources ([a550584](https://github.com/mctlhq/mctl-api/commit/a55058435f61d55dd67ea4dfe65c05effbd7f945))

## [4.183.1](https://github.com/mctlhq/mctl-api/compare/4.183.0...4.183.1) (2026-11-29)


### Bug Fixes

* **glovo:** make linking the next step and confirm a consent withdrawal ([1a9e4e8](https://github.com/mctlhq/mctl-api/commit/1a9e4e8cbc6ec5d7e822ae4a27276a308ffb620d))
* **glovo:** point an invited person to the next onboarding step ([8e72216](https://github.com/mctlhq/mctl-api/commit/8e72216e69ef995d475b4998a1f53b473a56cd95))
* **glovo:** say sign in again when the flow runs out before the question ([2d67008](https://github.com/mctlhq/mctl-api/commit/2d67008038641ceb967f5a41017e0b28ac1b3128))
* **oauth:** tell an unapproved Glovo sign-in where to request access ([4d3b8bb](https://github.com/mctlhq/mctl-api/commit/4d3b8bba96ea8450e9d9b35f1ce194cce48eb8dd))

## [4.183.0](https://github.com/mctlhq/mctl-api/compare/4.182.1...4.183.0) (2026-11-29)


### Features

* **glovo:** require consent c2-link-v3 and ask to renew an older one ([2491e0c](https://github.com/mctlhq/mctl-api/commit/2491e0c47aaed953cfcce52cc2f9726db0e2f756))
* **glovo:** require consent c2-link-v3 and ask to renew an older one ([831f7a5](https://github.com/mctlhq/mctl-api/commit/831f7a53477fae4225397ea5a91491193478a027))

## [4.182.1](https://github.com/mctlhq/mctl-api/compare/4.182.0...4.182.1) (2026-11-28)


### Bug Fixes

* accept .github proposal subjects in the review gate ([6356c0c](https://github.com/mctlhq/mctl-api/commit/6356c0c4840025dc9991adc4940dade73db1fd5d))
* accept .github proposal subjects in the review gate ([0525a06](https://github.com/mctlhq/mctl-api/commit/0525a06456d0bf9f35d6e2185778e5e4b7e73172))

## [4.182.0](https://github.com/mctlhq/mctl-api/compare/4.181.0...4.182.0) (2026-11-28)


### Features

* **agents:** issue-1195-security-dependency-maintenance-and-exac ([559a651](https://github.com/mctlhq/mctl-api/commit/559a65145c967b304afbd3678026b58ae0c3334e))


### Bug Fixes

* **glovo:** label a Google customer by the principal id tail ([63e8799](https://github.com/mctlhq/mctl-api/commit/63e879954fb77c7f68f3c97df85a2c0cdf69dca2))
* **glovo:** label a Google customer by the principal id tail ([3ef40a8](https://github.com/mctlhq/mctl-api/commit/3ef40a8393dd909f675821c9660f9cb316c3b9de))

## [4.181.0](https://github.com/mctlhq/mctl-api/compare/4.180.0...4.181.0) (2026-11-27)


### Features

* **agents:** issue-1203-security-glovo-rate-limit-post-glovo-acc ([9631079](https://github.com/mctlhq/mctl-api/commit/9631079a33c496de680c86ab866db516ff1d6bfd))
* **agents:** issue-1203-security-glovo-rate-limit-post-glovo-acc ([961a84e](https://github.com/mctlhq/mctl-api/commit/961a84ef08fae7f3096dcc13bb58f67ca2370b1f))
* **agents:** issue-1204-ci-lint-gosec-on-internal-api-takes-10-m ([d0a159d](https://github.com/mctlhq/mctl-api/commit/d0a159d02cb80c21f5b60b82ea78726f1a112131))


### Bug Fixes

* **ci:** install the linter without running it in the gosec job ([a2a8f09](https://github.com/mctlhq/mctl-api/commit/a2a8f095aa5fe8b3d18ff0449b5d3c2d66baf33c))
* **ci:** keep the gosec job inside the runner memory ([7049852](https://github.com/mctlhq/mctl-api/commit/704985204914585711197288eb5eebfefc267978))
* **ci:** never report an unfinished gosec timing run as clean ([5b6fa9d](https://github.com/mctlhq/mctl-api/commit/5b6fa9dc2312c5da1cb66e18b51e76f0f4255319))

## [4.180.0](https://github.com/mctlhq/mctl-api/compare/4.179.0...4.180.0) (2026-11-27)


### Features

* **api:** add the self-service Glovo access page ([fa05577](https://github.com/mctlhq/mctl-api/commit/fa05577f87ebcda7ac130035d963df3faf419271))


### Bug Fixes

* **api:** satisfy lint and log the callback discovery failure ([f5ffcc0](https://github.com/mctlhq/mctl-api/commit/f5ffcc018707093793eb52784c3b0992d71841e9))

## [4.179.0](https://github.com/mctlhq/mctl-api/compare/4.178.2...4.179.0) (2026-11-27)


### Features

* **mcp:** expose window removal on the shared portal ([7789cca](https://github.com/mctlhq/mctl-api/commit/7789cca5a663462d77792d97901c2eb80c6da739))
* **mcp:** expose window removal on the shared portal ([c50e7a7](https://github.com/mctlhq/mctl-api/commit/c50e7a73f0656dc339dc6d1539257b25d6e34e26))


### Bug Fixes

* **release-window:** match removal pre-check on the project window ([0352f3a](https://github.com/mctlhq/mctl-api/commit/0352f3af9e67c10bbc75f0ba12b368dd9434d848))
* **release-window:** match removal pre-check on the project window ([7a636ae](https://github.com/mctlhq/mctl-api/commit/7a636ae569554001100b6a1f3f9cb7a791317c01))
* **release-window:** satisfy lint and clarify the removal refusal ([94e264e](https://github.com/mctlhq/mctl-api/commit/94e264e96471ca6e54306bb1ed56fa786479d066))

## [4.178.2](https://github.com/mctlhq/mctl-api/compare/4.178.1...4.178.2) (2026-11-25)


### Bug Fixes

* **api:** ignore rate-limit window end in OAuth shadow comparisons ([e345a13](https://github.com/mctlhq/mctl-api/commit/e345a13653815a40dc6b5411f2a691820334033b))
* **ci:** probe postgres TCP readiness over 127.0.0.1:5432 ([4d4c08c](https://github.com/mctlhq/mctl-api/commit/4d4c08c48624ed0d7a2c8bf5a65734d299bd1bc2))
* **mcp:** count closed incidents by resolver and resolution day ([6580206](https://github.com/mctlhq/mctl-api/commit/65802061be46f72ab787dd0fd759479eacfa5fc8))
* **mcp:** count closed incidents by resolver and resolution day ([754b897](https://github.com/mctlhq/mctl-api/commit/754b8972aa47715ec9caf4de19681bdcb75ff8af))

## [4.178.1](https://github.com/mctlhq/mctl-api/compare/4.178.0...4.178.1) (2026-11-25)


### Bug Fixes

* **mcp:** finish the stats app handshake ([a5d018a](https://github.com/mctlhq/mctl-api/commit/a5d018a97c633970e8bb2f8133188ed99270894a))
* **mcp:** finish the stats app handshake ([77dd77e](https://github.com/mctlhq/mctl-api/commit/77dd77e9792a2bcaed759f11dc6d8c29fd059472))

## [4.178.0](https://github.com/mctlhq/mctl-api/compare/4.177.0...4.178.0) (2026-11-25)


### Features

* **mcp:** add a read-only statistics MCP App ([2d1c809](https://github.com/mctlhq/mctl-api/commit/2d1c809d1fc951e04c88b227af90d0818012af0e))
* **mcp:** add a read-only statistics MCP App ([db5757f](https://github.com/mctlhq/mctl-api/commit/db5757fdff3738e99e278d0bb886c0433bec5622))


### Bug Fixes

* **mcp:** compile the stats dashboard against current main ([8308e83](https://github.com/mctlhq/mctl-api/commit/8308e831a11fcf39857ed484c811fb40e5c48a54))
* **mcp:** keep stats gaps valid and scope multi-team reads ([39a0453](https://github.com/mctlhq/mctl-api/commit/39a0453572a5aa22a5c476653fdb59a9b71de9b8))
* **mcp:** parse decimal memory quantities as floats ([e8f7898](https://github.com/mctlhq/mctl-api/commit/e8f7898e055b1b8f53631214a8c2122a7808a6ef))

## [4.177.0](https://github.com/mctlhq/mctl-api/compare/4.176.0...4.177.0) (2026-11-24)


### Features

* **glovo:** owner card, decide-link token and access emails ([6b59918](https://github.com/mctlhq/mctl-api/commit/6b59918574a42e1c660f5ce87136b90599354013))
* **glovo:** owner card, decide-link token and access emails ([25b5788](https://github.com/mctlhq/mctl-api/commit/25b5788b9f388db7571f61c7a54b79c253d02a7a))
* **glovo:** separate email switch, token-only decide link ([5fb5ef3](https://github.com/mctlhq/mctl-api/commit/5fb5ef3a7b1cf8b31b7325712474845717cba77f))
* mctl_propose_window_removal (lift one deny sync window) ([030141a](https://github.com/mctlhq/mctl-api/commit/030141a42d9b127365c0c3060018a92a27f2e393))
* **oauth:** shadow-mode Google-only guard on the Glovo resources ([6793839](https://github.com/mctlhq/mctl-api/commit/6793839460ce13fb1938e47fda65e730d93a7d19))
* **oauth:** shadow-mode Google-only guard on the Glovo resources ([81a7a28](https://github.com/mctlhq/mctl-api/commit/81a7a2818bce3e0d20bd037b68a91082d22412a8))


### Bug Fixes

* **argocd:** mctl_get_sync_windows reads configured windows, not those in effect ([1fd4ed5](https://github.com/mctlhq/mctl-api/commit/1fd4ed5e9308c482bd946399df89a57804eb1807))
* **argocd:** read the configured sync windows, not the ones in effect ([95cb4d2](https://github.com/mctlhq/mctl-api/commit/95cb4d28df933bb1206303393b1ae8cf47da5120))
* **glovo:** keep the expired count when the token prune fails ([e307d47](https://github.com/mctlhq/mctl-api/commit/e307d477a7497fabf3c8ce459583e03e33c38cdb))
* **glovo:** keep the expired count when the token prune fails ([4ff3467](https://github.com/mctlhq/mctl-api/commit/4ff3467abcf493442963dd1afeb9f43f1e0af9ec))

## [4.176.0](https://github.com/mctlhq/mctl-api/compare/4.175.0...4.176.0) (2026-11-23)


### Features

* **glovo:** MFA decision page and admin list for access requests ([2bc9bd3](https://github.com/mctlhq/mctl-api/commit/2bc9bd3c8e72e0817ca2b05ad2fc786bdfac0035))
* **glovo:** MFA decision page and admin list for access requests ([d009085](https://github.com/mctlhq/mctl-api/commit/d0090851022b0f905bf64d41c456aafa7513a502))
* **glovo:** require approved access for the glovo:c2 grant when the flag is on ([22ab256](https://github.com/mctlhq/mctl-api/commit/22ab256db159c7b76d7d7722ebe0ef5f1b9c6852))
* **glovo:** require approved access for the glovo:c2 grant when the flag is on ([6e99077](https://github.com/mctlhq/mctl-api/commit/6e99077d40d9499a20647407d389aa95c55eddfc))


### Bug Fixes

* **deps:** bump opentelemetry to 1.47.0 (GO-2026-6974) ([467204f](https://github.com/mctlhq/mctl-api/commit/467204f7ae1bdc5c04e6f1ffe1ba7829ca1ed3f2))
* **deps:** bump opentelemetry to 1.47.0 (GO-2026-6974) ([2e4a39c](https://github.com/mctlhq/mctl-api/commit/2e4a39c0dd8992824286b6cc5539efdc51f74987))
* **glovo:** refuse a self-rejection on the access page, fix lint ([92c838e](https://github.com/mctlhq/mctl-api/commit/92c838e468c3905e4a218241dd3431c49c8757f6))

## [4.175.0](https://github.com/mctlhq/mctl-api/compare/4.174.0...4.175.0) (2026-11-23)


### Features

* **api:** glovo access-request routes and access field (dark) ([6971b2e](https://github.com/mctlhq/mctl-api/commit/6971b2e5d67de04a7f64ad685292ffe349994cae))
* **api:** glovo access-request routes and access field (dark) ([35d1d30](https://github.com/mctlhq/mctl-api/commit/35d1d308e6b96771889ac637384d007321b4ae96))
* **glovoconsent:** per-principal Glovo access request store ([6d01897](https://github.com/mctlhq/mctl-api/commit/6d01897380d1654113602e46f1d40ff137de3b18))


### Bug Fixes

* **glovoconsent:** take the access backfill only when AccessRequired is on ([0dd1b65](https://github.com/mctlhq/mctl-api/commit/0dd1b65a29aff81ca4c854a379c5a4dad50e1744))
* **glovo:** refuse GLOVO_ACCESS_REQUIRED=true until the grant source gates on access ([b43c389](https://github.com/mctlhq/mctl-api/commit/b43c389e53238052e746968b85be2e76814e28d3))

## [4.174.0](https://github.com/mctlhq/mctl-api/compare/4.173.1...4.174.0) (2026-11-23)


### Features

* **agents:** issue-1158-fix-contract-reconcile-automation-v1-wit ([e61c835](https://github.com/mctlhq/mctl-api/commit/e61c835691a9b6170045abf7c1ed0147b42600a0))
* **agents:** issue-1158-fix-contract-reconcile-automation-v1-wit ([da8bba3](https://github.com/mctlhq/mctl-api/commit/da8bba38cc7bb2891c92f8ecb62a4a8d29417f6b))
* **mcp:** expose the sync-window tools on the shared portal ([64ce2c6](https://github.com/mctlhq/mctl-api/commit/64ce2c61034b388bd3d35646441e634cb96d8713))
* **mcp:** expose the sync-window tools on the shared portal ([41b91c1](https://github.com/mctlhq/mctl-api/commit/41b91c1ad932ecbcf828e552e5b2bc95e4612111))
* **release-window:** consent surfaces say the approval queues the PR for merge ([0517b63](https://github.com/mctlhq/mctl-api/commit/0517b63aaa258b54eb2643ecb95f1ccea5f9b1a5))
* **release-window:** say on the consent surfaces that the approval queues the PR for merge ([7aca28e](https://github.com/mctlhq/mctl-api/commit/7aca28e320303df67a2eff3dbab7ec1e8887d19e))


### Bug Fixes

* **automation:** accurate nolint rationale, golden event-key test ([27c064f](https://github.com/mctlhq/mctl-api/commit/27c064f8071669a679c545b24606837cab8575c7))
* **automation:** satisfy gosec G115 and staticcheck SA4000 in contract package ([9408c6d](https://github.com/mctlhq/mctl-api/commit/9408c6d9e1bb68f4bbd6330b6aee3e8720684290))

## [4.173.1](https://github.com/mctlhq/mctl-api/compare/4.173.0...4.173.1) (2026-11-22)


### Bug Fixes

* **release-window:** keep the specific state answer for an expired executed window ([fbe1210](https://github.com/mctlhq/mctl-api/commit/fbe12108e90af7a216982e58216fa8285745134a))
* **release-window:** settle after a client disconnect and report an expired claim ([acee68a](https://github.com/mctlhq/mctl-api/commit/acee68afdc370628a665030cab1672eda7cdaad8))
* **release-window:** settle after a client disconnect and report an expired claim ([07942f8](https://github.com/mctlhq/mctl-api/commit/07942f89adad2b5754c81e80317308bbf9945126))
* **release-window:** start the settle deadline after the dispatch returns ([eec20ff](https://github.com/mctlhq/mctl-api/commit/eec20ffad7cd84cc736a0346b318462d5ef43119))

## [4.173.0](https://github.com/mctlhq/mctl-api/compare/4.172.0...4.173.0) (2026-11-22)


### Features

* **oauth:** audit and count dynamic client registrations ([da33bbb](https://github.com/mctlhq/mctl-api/commit/da33bbb4477243512af3abe4e550adb85158f644)), closes [#200](https://github.com/mctlhq/mctl-api/issues/200)
* **release-window:** execute an approved window by one workflow dispatch (S3) ([e4d29aa](https://github.com/mctlhq/mctl-api/commit/e4d29aaa8656a4cb749aa69095bc8e22ff5ac4ed))
* **release-window:** execute an approved window by one workflow dispatch (S3) ([549d77b](https://github.com/mctlhq/mctl-api/commit/549d77b5325a2f3f2cfe14d1606adf36e7fd162a))
* **release-window:** MFA decide page for release.window requests (S2) ([7e040ba](https://github.com/mctlhq/mctl-api/commit/7e040ba0a074da74d455cbe33efb427da18e3874))
* **release-window:** MFA decide page for release.window requests (S2) ([9a304e3](https://github.com/mctlhq/mctl-api/commit/9a304e348e133698ed0369faefad2ae2539b7670))
* **release-window:** request and read release.window approvals (S1) ([d9d2ad1](https://github.com/mctlhq/mctl-api/commit/d9d2ad110a6bc1db99dc9f0a8c0082ffd84a85f9))
* **release-window:** request and read release.window approvals (S1) ([263b16b](https://github.com/mctlhq/mctl-api/commit/263b16b64e0af0fca3129c63aa393e13b4f168c2))


### Bug Fixes

* **api:** bound metrics label cardinality for unmatched routes ([ab53064](https://github.com/mctlhq/mctl-api/commit/ab530647fe9f3dcc73052b193fa42a421f4e4870)), closes [#241](https://github.com/mctlhq/mctl-api/issues/241)
* **api:** resolve already team-prefixed names in service status ([fe27964](https://github.com/mctlhq/mctl-api/commit/fe27964199ab00e3bf95d20ae72ca8c0a25f45d0))
* **api:** resolve already team-prefixed names in service status ([524d08b](https://github.com/mctlhq/mctl-api/commit/524d08b2ab94fc091e2a10c5bf4ecd3e3a3ca694))
* **auth:** fail login closed when tenant group resolution fails ([3e53a98](https://github.com/mctlhq/mctl-api/commit/3e53a98800a7d7d8a9ab77a9b58346792a268a75)), closes [#158](https://github.com/mctlhq/mctl-api/issues/158)
* bound metrics labels, validate tenant names, fail login closed ([5062295](https://github.com/mctlhq/mctl-api/commit/5062295fbd4b1d2c5949d4bd21985b16b8fb5f6c))
* **gitops:** re-materialize known_hosts when the cached file is gone ([285fd10](https://github.com/mctlhq/mctl-api/commit/285fd1077b7aaa9f133fa0c69094a1334d427620)), closes [#233](https://github.com/mctlhq/mctl-api/issues/233)
* **gitops:** skip invalidly named tenant directories in scans ([98e8a51](https://github.com/mctlhq/mctl-api/commit/98e8a51664d2f122799d87d334d248ca8211f462))
* **gitops:** validate tenant names before building a filesystem path ([4f63860](https://github.com/mctlhq/mctl-api/commit/4f63860a4a1c440280fc9d8d6581c7f3ec543245)), closes [#232](https://github.com/mctlhq/mctl-api/issues/232)
* **lifecycle:** pin last_seen_at in the HandoffStart update ([38d27fb](https://github.com/mctlhq/mctl-api/commit/38d27fba3ea0dd210fed7a03d6666eb4a05dc029)), closes [#343](https://github.com/mctlhq/mctl-api/issues/343)
* **mcp:** redact upstream errors in remove-domain warning and prompt ([ce800b9](https://github.com/mctlhq/mctl-api/commit/ce800b9b4b400d76a30db1333e873102819d3d91))
* **mcp:** redact upstream secrets in every tool error result ([7485f79](https://github.com/mctlhq/mctl-api/commit/7485f7927ac9422c4b2c3df6da2e5a5a770b1449))
* **mcp:** redact upstream secrets in every tool error result ([2307a04](https://github.com/mctlhq/mctl-api/commit/2307a04c79f689a5b57affc7d96aced08b7cba13)), closes [#299](https://github.com/mctlhq/mctl-api/issues/299)
* **mcp:** strip userinfo before the API-URL match, keep pointer content, nil-safe redactUpstream ([ab57d14](https://github.com/mctlhq/mctl-api/commit/ab57d14eca1e3199b4e3cf7de1008968ce882cb3))
* **operations:** keep single-service enum to scaffolded services ([d67ff86](https://github.com/mctlhq/mctl-api/commit/d67ff862b2643f12b0905cd8188f66118fe36880)), closes [#274](https://github.com/mctlhq/mctl-api/issues/274)
* **release-window:** bound the schedule and tighten the duration form ([636f079](https://github.com/mctlhq/mctl-api/commit/636f079eaeb5c37bab1454c941042342675dac77))
* **release-window:** drop an unused field from the window page ([7d061bf](https://github.com/mctlhq/mctl-api/commit/7d061bf647955f0f02e6d6745d0e3bffb5eadf8d))

## [4.172.0](https://github.com/mctlhq/mctl-api/compare/4.171.0...4.172.0) (2026-11-21)


### Features

* **mcp:** admin-only read of Argo CD sync windows ([761edde](https://github.com/mctlhq/mctl-api/commit/761edde2eacce8d247426b63cac38c013b754f12))
* **mcp:** admin-only read of Argo CD sync windows ([483f726](https://github.com/mctlhq/mctl-api/commit/483f726b242af72c9feca1e58577139a98bfa401))


### Bug Fixes

* **argocd:** send the singular project to the syncwindows endpoint ([adefccf](https://github.com/mctlhq/mctl-api/commit/adefccfe4980fc3c127107728be1a724b20a5b93))
* **mcp:** coerce scalar tool arguments instead of dropping them ([2213a67](https://github.com/mctlhq/mctl-api/commit/2213a67b0018a9e7bb6c6fd86c36b839b6742b56))
* **mcp:** coerce scalar tool arguments instead of dropping them ([c95acdc](https://github.com/mctlhq/mctl-api/commit/c95acdc7b89a3d3b883a8a07b8bd0a345a29c6e9))

## [4.171.0](https://github.com/mctlhq/mctl-api/compare/4.170.3...4.171.0) (2026-11-21)


### Features

* **agents:** issue-229-p1-the-gitops-token-is-passed-to-git-in ([f0f4644](https://github.com/mctlhq/mctl-api/commit/f0f46446339e6509b62ee45e5ac4fc3e18585c7a))


### Bug Fixes

* **agents:** issue-229-p1-the-gitops-token-is-passed-to-git-in ([15dc18c](https://github.com/mctlhq/mctl-api/commit/15dc18c7eb8651beb8a730606e1a008fac3f68b3))
* **ci:** fix failing required checks on issue-229-p1-the-gitops-token-is-passed-to-git-in ([430dc3a](https://github.com/mctlhq/mctl-api/commit/430dc3a2587d174cc8879ae8ae2a2cf450401b64))

## [4.170.3](https://github.com/mctlhq/mctl-api/compare/4.170.2...4.170.3) (2026-11-21)


### Miscellaneous Chores

* **boot:** record the initCtx sweep next to the late-store contexts ([fba0bcf](https://github.com/mctlhq/mctl-api/commit/fba0bcf8bc08cd5d2d92e7cfc222c161749dbd53))

## [4.170.2](https://github.com/mctlhq/mctl-api/compare/4.170.1...4.170.2) (2026-11-20)


### Bug Fixes

* **boot:** one init context per late store ([c94a2ae](https://github.com/mctlhq/mctl-api/commit/c94a2ae48cb5d9b697eb1ee0f8759f07a95fdea5))
* **boot:** open late stores on a live context, not the released initCtx ([f9a125f](https://github.com/mctlhq/mctl-api/commit/f9a125f92c68fb825517c7e1058b716ddbf59c7a))
* **boot:** open late stores on a live context, not the released initCtx ([84af8ca](https://github.com/mctlhq/mctl-api/commit/84af8caf70e9f1dd36f2a2144586c813d9535f6f))

## [4.170.1](https://github.com/mctlhq/mctl-api/compare/4.170.0...4.170.1) (2026-11-19)


### Bug Fixes

* **oauth:** consent page for every client kind on the link resource ([7c98d0c](https://github.com/mctlhq/mctl-api/commit/7c98d0ceadf729d19b251a20b289708cf935cb7c))
* **oauth:** show the consent page to every client kind on the link resource ([58c219f](https://github.com/mctlhq/mctl-api/commit/58c219fa760298bc6dfa44cb3af9cc8b9150b18b))

## [4.170.0](https://github.com/mctlhq/mctl-api/compare/4.169.1...4.170.0) (2026-11-18)


### Features

* **deploy:** let a DeployIntent expose a Service port below 1024 ([c6ace41](https://github.com/mctlhq/mctl-api/commit/c6ace41f96f6acb4ccad2354db5c70967f06139e))
* **glovo:** masked identity on the consent service read (mctl-glovo[#42](https://github.com/mctlhq/mctl-api/issues/42)) ([1b7e06e](https://github.com/mctlhq/mctl-api/commit/1b7e06ee174fe795a01bae21d49bda7a0969d8ec))
* **oauth:** glovo link resource with forced fresh login ([e81beff](https://github.com/mctlhq/mctl-api/commit/e81beffa95d464a5721e5ffb2495f37e47b161aa))
* **oauth:** glovo link resource with forced fresh login ([14f3531](https://github.com/mctlhq/mctl-api/commit/14f3531e12fb721f6a10eb9a813337b8e00fb231))


### Bug Fixes

* **api:** decide DevLoop approvals on the decide page only ([fca507e](https://github.com/mctlhq/mctl-api/commit/fca507e29f8aef7ca69754baad0c609e4606ed43))
* **api:** decide DevLoop approvals on the decide page only ([2019361](https://github.com/mctlhq/mctl-api/commit/2019361bda0f50a6d006e0b0d7e27e273adce51c))
* **api:** gate the refusal decide_url on grant visibility ([236b60e](https://github.com/mctlhq/mctl-api/commit/236b60ec4098ef4b8b460306b0c632a6984e71b8))
* **api:** keep a closed DevLoop grant's state refusal; lint ([46569d7](https://github.com/mctlhq/mctl-api/commit/46569d7e468f63d8f071b23ed62d284a973ac434))
* **api:** refuse direct mctl-agents-approve without the decide page ([7f14cb2](https://github.com/mctlhq/mctl-api/commit/7f14cb242b5721cd093e74741a3e14f30b71302c))
* **api:** refuse direct mctl-agents-approve without the decide page ([0453322](https://github.com/mctlhq/mctl-api/commit/04533226a5f444c0eb4a884ac338be224e2eb0db))
* **glovo:** bump the consent version constant to c2-link-v2 ([bf4d577](https://github.com/mctlhq/mctl-api/commit/bf4d577f395800faef1da17e0eff84e41d442651))
* **glovo:** record consent text version c2-link-v2 ([a4cbf88](https://github.com/mctlhq/mctl-api/commit/a4cbf8872ba3be0dd0332b942156cb8bf199dda9))
* **glovo:** record consent text version c2-link-v2 ([52b0595](https://github.com/mctlhq/mctl-api/commit/52b0595e21da58a594fd9fdf18320754a4d1a75c))
* **oauth:** use a switch for the code issuer ([89e5407](https://github.com/mctlhq/mctl-api/commit/89e5407f318645bd8c08f9689bee444c7443e322))

## [4.169.1](https://github.com/mctlhq/mctl-api/compare/4.169.0...4.169.1) (2026-11-18)


### Bug Fixes

* **api:** refuse a decide link whose binding is not exact ([afdad78](https://github.com/mctlhq/mctl-api/commit/afdad785fc65cd1d53d4f079ead3bf3780f6f3aa))
* **api:** refuse a decide link whose binding is not exact ([0469fed](https://github.com/mctlhq/mctl-api/commit/0469fed5e6bda50366b86b13692ec62535d67b11))
* **zitadelhook:** read Google userinfo under rawInformation.User ([91d269e](https://github.com/mctlhq/mctl-api/commit/91d269e4e5890f71d707f02d093dda94cab48a31))

## [4.169.0](https://github.com/mctlhq/mctl-api/compare/4.168.0...4.169.0) (2026-11-18)


### Features

* **api:** --check-config validates the zitadel-iac Secret values without booting ([e12bd6c](https://github.com/mctlhq/mctl-api/commit/e12bd6c1213ec4bec38ddabeea77453139fc4f67))
* **api:** link tag commit and release on the release approval page ([98bdd6b](https://github.com/mctlhq/mctl-api/commit/98bdd6b85f2b1f409b0ded17b310441bbba3abbf))
* **api:** link tag commit and release on the release approval page ([8972d94](https://github.com/mctlhq/mctl-api/commit/8972d94c4779812a6a7ce7e36b41c6eaec8adc87))
* **api:** require MFA on the DevLoop decide page, hand out decide_url ([57563a9](https://github.com/mctlhq/mctl-api/commit/57563a9384f53124572bdc3f5bec453886f56016))
* **auth:** allow service_subjects with customers_org_id ([d1e3394](https://github.com/mctlhq/mctl-api/commit/d1e33943951c102270019a212093c71e0309ef7e))
* **chart:** optional sidecar slots and pod securityContext ([7118647](https://github.com/mctlhq/mctl-api/commit/7118647f4fb5c7761d14e2fba8c5b3fa301023c1))


### Bug Fixes

* **check-config:** iterate OIDC entries by index (gocritic rangeValCopy) ([69dd8d3](https://github.com/mctlhq/mctl-api/commit/69dd8d31a9f4a63fdf02ddd75a86b9442f7c6528))

## [4.168.0](https://github.com/mctlhq/mctl-api/compare/4.167.0...4.168.0) (2026-11-18)


### Features

* **api:** link commits and preview host on the deploy approval page ([a0306e1](https://github.com/mctlhq/mctl-api/commit/a0306e1433792bf8f20f23e3a81a4b9e1bb4f1f3))


### Bug Fixes

* **approval-page:** fit long hashes, say where a promotion goes, end with close-tab ([438007a](https://github.com/mctlhq/mctl-api/commit/438007acb35e194e4016b8c7b81f254275bfec22))
* **approval-page:** fit long hashes, say where a promotion goes, end with close-tab ([ad889ab](https://github.com/mctlhq/mctl-api/commit/ad889ab9a68307d2c6ed1d87389ae7193df4afec))
* **release:** say on the approval page that the ledger is enforced ([a101af2](https://github.com/mctlhq/mctl-api/commit/a101af2ee997a14eab81bedd39f45f8c5ff5c4b5))
* **release:** say on the approval page that the ledger is enforced ([193abba](https://github.com/mctlhq/mctl-api/commit/193abba9ee9e8d38abda0450b0781fbca5898760)), closes [#1022](https://github.com/mctlhq/mctl-api/issues/1022)

## [4.167.0](https://github.com/mctlhq/mctl-api/compare/4.166.0...4.167.0) (2026-11-17)


### Features

* **deploy:** rollback_deployment behind an owner's grant ([ea0632f](https://github.com/mctlhq/mctl-api/commit/ea0632fe430b5a4b1c6225be68349ac75a87224a))
* **deploy:** rollback_deployment behind an owner's grant ([8780f98](https://github.com/mctlhq/mctl-api/commit/8780f98fc30a76897e206c7cd7bd2968746802ea))


### Bug Fixes

* **deploy:** rollback apply drops deployment_id; governed workspaces need a grant ([46694e8](https://github.com/mctlhq/mctl-api/commit/46694e87dd56c53bc0efd84572b9fdc90b039824))
* **operations:** read the workflow's own root-node outputs ([050a960](https://github.com/mctlhq/mctl-api/commit/050a96076f4fd145d6c6386bfcf97c4c5ced4566))
* **operations:** read the workflow's own root-node outputs ([9b600a2](https://github.com/mctlhq/mctl-api/commit/9b600a259064518bed37d566d405fc5718917743))

## [4.166.0](https://github.com/mctlhq/mctl-api/compare/4.165.1...4.166.0) (2026-11-17)


### Features

* **deploy:** compare a promoted digest with the preview's ([52a2a4d](https://github.com/mctlhq/mctl-api/commit/52a2a4d2e0629131202c7af8fa040f419bfa0ad2))
* **deploy:** compare a promoted digest with the preview's ([5067b9d](https://github.com/mctlhq/mctl-api/commit/5067b9d886638c12ab91c2e4aa5c2d530aa29033))
* **deploy:** promote a verified preview to production behind an owner grant ([71e179d](https://github.com/mctlhq/mctl-api/commit/71e179d29511f817ed5f24a6a2f40726de292852))


### Bug Fixes

* **api:** stop release page claiming the gate enforces the ledger ([27daa52](https://github.com/mctlhq/mctl-api/commit/27daa5276e6b28b4627868527936d7d1614b3e3b))
* **api:** stop release page claiming the gate enforces the ledger ([7ae67a4](https://github.com/mctlhq/mctl-api/commit/7ae67a49165d1a95b7daf8687d4ffb696ddb9ea7))
* **deploy:** lint evalOrder in reconcile test ([508574b](https://github.com/mctlhq/mctl-api/commit/508574bbd9039426b1e88fd5da5ef9bb6afc333c))
* **deploy:** lint singleCaseSwitch in promote handler ([d82da1f](https://github.com/mctlhq/mctl-api/commit/d82da1f8dc047480eace76139f7a62e1d739475d))

## [4.165.1](https://github.com/mctlhq/mctl-api/compare/4.165.0...4.165.1) (2026-11-17)


### Bug Fixes

* **api:** accept ZITADEL's multi-audience ID token on the release page ([ebca574](https://github.com/mctlhq/mctl-api/commit/ebca574540a806b56d50bc0822876442b6a24984))

## [4.165.0](https://github.com/mctlhq/mctl-api/compare/4.164.0...4.165.0) (2026-11-17)


### Features

* **auth:** service_subjects pins ZITADEL machine users to kind service ([96d425b](https://github.com/mctlhq/mctl-api/commit/96d425be457855e49571416623f521e030492535))
* **auth:** service_subjects pins ZITADEL machine users to kind service ([b3d6876](https://github.com/mctlhq/mctl-api/commit/b3d68765850c2153c14ef2f0c95cf16ba706686f))
* **deploy:** plan and apply a preview onboard from a DeployIntent ([89e3dc8](https://github.com/mctlhq/mctl-api/commit/89e3dc86d3938473e0ba3d92bcbceaa2d6f069e9))
* **deploy:** plan and apply a preview onboard from a DeployIntent ([d45bcc4](https://github.com/mctlhq/mctl-api/commit/d45bcc4a955aaa2afc784e513524584cfe4cb739))
* **deploy:** rollback-revision operation restores a deployment's values ([e381039](https://github.com/mctlhq/mctl-api/commit/e381039fb76ef70fdf739b5808704a0a255f5a27))


### Bug Fixes

* **deploy:** onboard plan checked at plan and decide time, audit keeps values out ([5786817](https://github.com/mctlhq/mctl-api/commit/57868170428d9ae0b12c8cd3f8115871e85997a8))

## [4.164.0](https://github.com/mctlhq/mctl-api/compare/4.163.0...4.164.0) (2026-11-17)


### Features

* **api:** admin route for the mctl-glovo C2 kill switch (dark) ([31dcf27](https://github.com/mctlhq/mctl-api/commit/31dcf274b88d4532449ad23811d389c5e03e2fa2))
* **api:** admin route for the mctl-glovo C2 kill switch (dark) ([e77ef04](https://github.com/mctlhq/mctl-api/commit/e77ef045904d3be6a698e5bd95316fbb373787df))
* **deploy-record:** record commit_sha, argo_revision and health from the workflow ([4886d07](https://github.com/mctlhq/mctl-api/commit/4886d07f40f50538d88481e0b853572b3d234c55))
* **deploy-record:** record commit_sha, argo_revision and health from the workflow ([35aa6c7](https://github.com/mctlhq/mctl-api/commit/35aa6c78844ca8b363c3b51f6e052ed1fa032faf)), closes [#1048](https://github.com/mctlhq/mctl-api/issues/1048)
* **helm:** releaseApprovalUISecret slot for the release approval page ([dee0939](https://github.com/mctlhq/mctl-api/commit/dee09394a05e3dd1effd6e8f587df855884ec05c))
* **helm:** releaseApprovalUISecret slot for the release approval page ([679187c](https://github.com/mctlhq/mctl-api/commit/679187cda916df48d7559e2fa9aa1827283c9c7f)), closes [#1022](https://github.com/mctlhq/mctl-api/issues/1022)
* **release:** ledger kind and routes for owner release grants (S1) ([7bc5bdb](https://github.com/mctlhq/mctl-api/commit/7bc5bdb6b8908883789dca759b405ccbcd41369a))
* **release:** ledger kind and routes for owner release grants (S1) ([51ebf8f](https://github.com/mctlhq/mctl-api/commit/51ebf8f338428729a98acf9cddf71d54498df44d))
* **release:** release approval page decides release grants (S2) ([45ae2d8](https://github.com/mctlhq/mctl-api/commit/45ae2d896d6fe631690d9e6509d9fae0f702e4d6))
* **release:** release approval page decides release grants (S2) ([f723d73](https://github.com/mctlhq/mctl-api/commit/f723d73d92796351eeb09b0510bc3f66178d6884)), closes [#1022](https://github.com/mctlhq/mctl-api/issues/1022)


### Bug Fixes

* **api:** clear golangci-lint findings on the kill-switch PR ([4081adc](https://github.com/mctlhq/mctl-api/commit/4081adc4ecd0eccbacb0f00acf59cbe982f68798))
* **api:** kill-switch router test, audit, ZITADEL token file ([2550374](https://github.com/mctlhq/mctl-api/commit/2550374c93e07add137240b62a5dc8284314ed78))
* **release:** match the reader's git ref exactly, not by suffix ([836c940](https://github.com/mctlhq/mctl-api/commit/836c9402ac262fd52705525353fb60538f30a3f3)), closes [#1022](https://github.com/mctlhq/mctl-api/issues/1022)
* **release:** separate GHCR credential; review P3s on [#1090](https://github.com/mctlhq/mctl-api/issues/1090) ([ad23f0c](https://github.com/mctlhq/mctl-api/commit/ad23f0c317d2608c0add0dda81d31403b5fb827f))

## [4.163.0](https://github.com/mctlhq/mctl-api/compare/4.162.0...4.163.0) (2026-11-16)


### Features

* **glovo:** personal grant for consenting humans with no team ([b98ae26](https://github.com/mctlhq/mctl-api/commit/b98ae26b0187bb66a5ab752fbadd6b5ce496c2ad))
* **glovo:** personal grant for consenting humans with no team ([cf3c7e9](https://github.com/mctlhq/mctl-api/commit/cf3c7e94f4650c5427fc744769fc6bad93870dd2)), closes [#1079](https://github.com/mctlhq/mctl-api/issues/1079)


### Bug Fixes

* **signup:** an open allowlist creates accounts, not workspaces ([cff5b37](https://github.com/mctlhq/mctl-api/commit/cff5b37683e7f6d17878b465a4621887e3aabeac))
* **signup:** an open allowlist creates accounts, not workspaces ([81c438f](https://github.com/mctlhq/mctl-api/commit/81c438f65dfc790d2488119bc9014965cd49578e))

## [4.162.0](https://github.com/mctlhq/mctl-api/compare/4.161.3...4.162.0) (2026-11-16)


### Features

* **api:** delete Google customers by their Google subject ([1bef08a](https://github.com/mctlhq/mctl-api/commit/1bef08af802dc64e7cc38fd98657fbf3f9aee223))
* **api:** delete Google customers by their Google subject ([b9e4bdd](https://github.com/mctlhq/mctl-api/commit/b9e4bdda0c1db2704209ac099e0a43910b1c8073)), closes [#1079](https://github.com/mctlhq/mctl-api/issues/1079)
* **api:** resolve and admit Google customers by provider ([e4595c5](https://github.com/mctlhq/mctl-api/commit/e4595c5519dfee67645abfc15c8e5d9d21f01eb4))
* **api:** resolve and admit Google customers by provider ([723886b](https://github.com/mctlhq/mctl-api/commit/723886b9d5ffbdb2e174c15cc96a06bc8e104659))
* **auth:** resolve Google customers by their Google subject ([bdee3e4](https://github.com/mctlhq/mctl-api/commit/bdee3e44a0e8f644909349d03fb148651f316a10))
* **auth:** resolve Google customers by their Google subject ([65b6122](https://github.com/mctlhq/mctl-api/commit/65b612299d5a6595364bfc658434537be5859dbe)), closes [#1079](https://github.com/mctlhq/mctl-api/issues/1079)
* **deploy:** complete deployment records from Argo ([b895afe](https://github.com/mctlhq/mctl-api/commit/b895afedb89274d9cb945d16fda75cb239dde1d2))
* **deploy:** complete deployment records from Argo ([1ea4ee7](https://github.com/mctlhq/mctl-api/commit/1ea4ee721d1ce74599d9c1072ccb574d2784c76c)), closes [#1047](https://github.com/mctlhq/mctl-api/issues/1047)
* **deploy:** record each applied plan as a DeployRecord ([49410a9](https://github.com/mctlhq/mctl-api/commit/49410a96b3f6f018f47ce7fcaaef0ed49d77a314))
* **glovo:** C2-1c consent record for linking a Glovo account ([5d88cea](https://github.com/mctlhq/mctl-api/commit/5d88ceacdba4fbc29b46cca58e0401773fa8e66d))
* **glovo:** C2-1c consent record for linking a Glovo account ([96bd5bf](https://github.com/mctlhq/mctl-api/commit/96bd5bf2af1b917810f3586e5125709f20adcb40))
* **zitadelhook:** accept a Google IdP on the customers org ([ee0ac32](https://github.com/mctlhq/mctl-api/commit/ee0ac329f5747362241bb9df00423a0f763e7a9c))
* **zitadelhook:** accept a Google IdP on the customers org ([d04130c](https://github.com/mctlhq/mctl-api/commit/d04130c20eb61202075af8b7a6c318afa4f4e233)), closes [#1079](https://github.com/mctlhq/mctl-api/issues/1079)


### Bug Fixes

* **deploy:** apply a plan once and record only certain submit outcomes ([dfde6b6](https://github.com/mctlhq/mctl-api/commit/dfde6b60d413f011458b2b7094d6bba5d765eaa2)), closes [#1047](https://github.com/mctlhq/mctl-api/issues/1047)
* **deploy:** bound the record queue, share the digest check ([2fd975c](https://github.com/mctlhq/mctl-api/commit/2fd975c18505df7c9a11ff3930c53e4eb313f671)), closes [#1047](https://github.com/mctlhq/mctl-api/issues/1047)
* **deploy:** point failed applies at a new plan, record unprepared runs ([3524db2](https://github.com/mctlhq/mctl-api/commit/3524db26ba04094608c5c360a5ca28de50143889)), closes [#1047](https://github.com/mctlhq/mctl-api/issues/1047)
* **glovoconsent:** bound tx waits, audit refusals, check every read ([7672a38](https://github.com/mctlhq/mctl-api/commit/7672a38d54a22a9567b8f930b02a53468be97896))
* **zitadelhook:** name Google links outside customers in the reason ([80acbcd](https://github.com/mctlhq/mctl-api/commit/80acbcd2a1f4a9f266f4748a370ef0d17b2c734e)), closes [#1079](https://github.com/mctlhq/mctl-api/issues/1079)
* **zitadelhook:** pid-only member reserves no login ([720b1d3](https://github.com/mctlhq/mctl-api/commit/720b1d3bf5b15b7d2048327493654339daff7fe1))
* **zitadelhook:** pid-only member reserves no login ([9c66289](https://github.com/mctlhq/mctl-api/commit/9c66289ac5b8b98d52d838d5b68292b331d73fe4))

## [4.161.3](https://github.com/mctlhq/mctl-api/compare/4.161.2...4.161.3) (2026-11-16)


### Bug Fixes

* **deploy:** compare plan values over the chart defaults ([1718e17](https://github.com/mctlhq/mctl-api/commit/1718e17d41594cb2dbb75ae9fd69b3f824c1b171))
* **deploy:** compare plan values over the chart defaults ([f73f237](https://github.com/mctlhq/mctl-api/commit/f73f2377e11406b8c4fe6a36dd3768c55f4896cd))

## [4.161.2](https://github.com/mctlhq/mctl-api/compare/4.161.1...4.161.2) (2026-11-16)


### Bug Fixes

* **deployplan:** sync compiler and golden fixtures with mctl-gitops preview deploy ([cefd0a9](https://github.com/mctlhq/mctl-api/commit/cefd0a9633a08488094d8b55767fcfc6df106f68))
* **oauth:** prevent double submit on consent forms ([9927944](https://github.com/mctlhq/mctl-api/commit/9927944c344d438fbcbbc3735fb6785e8d1889fd))
* **oauth:** prevent double submit on consent forms ([952a8bd](https://github.com/mctlhq/mctl-api/commit/952a8bd956334f245f3b00d4ee1073ae176f6c74))

## [4.161.1](https://github.com/mctlhq/mctl-api/compare/4.161.0...4.161.1) (2026-11-15)


### Bug Fixes

* **oauth:** address review comments on consent form-action and deny button ([15f29d1](https://github.com/mctlhq/mctl-api/commit/15f29d1e6456b850d9afd72f19818363ccab1c03))
* **oauth:** allow google redirect origins in consent form-action and strip CSP on redirect ([8210506](https://github.com/mctlhq/mctl-api/commit/821050688b36e3f0ec0d14ba2db7bc4c19e4bde5))
* **oauth:** allow google redirect origins in consent form-action and strip CSP on redirect ([33fd3df](https://github.com/mctlhq/mctl-api/commit/33fd3df2c3f50d4453395deea1ace0539df0ce06))

## [4.161.0](https://github.com/mctlhq/mctl-api/compare/4.160.0...4.161.0) (2026-11-15)


### Features

* **auth:** registry of downstream MCP resources (OAUTH_MCP_RESOURCES) ([d63340f](https://github.com/mctlhq/mctl-api/commit/d63340f19dea4403f86494213fdbeee6f903adc4))
* **auth:** registry of downstream MCP resources (OAUTH_MCP_RESOURCES) ([de8982c](https://github.com/mctlhq/mctl-api/commit/de8982cf7ceb646e5d61071025360bf646ae894f))


### Bug Fixes

* **auth:** refuse downstream refreshes before rotating the token ([aae2ae2](https://github.com/mctlhq/mctl-api/commit/aae2ae21eb30c367f17876e3a9a6dd9553016586))
* **oauth:** refuse wildcard redirect entries the matcher would widen ([89f8320](https://github.com/mctlhq/mctl-api/commit/89f8320384f736b595c3bbb53a6da18caab48747))

## [4.160.0](https://github.com/mctlhq/mctl-api/compare/4.159.0...4.160.0) (2026-11-15)


### Features

* **oauth:** support wildcard redirect prefixes in AllowedRedirectURIs ([64e44c9](https://github.com/mctlhq/mctl-api/commit/64e44c9aff36bea74190a882f5605631fa0baa92))
* **oauth:** support wildcard redirect prefixes in AllowedRedirectURIs ([08b4560](https://github.com/mctlhq/mctl-api/commit/08b456015a28d8b7c36b6f24e0169bd07bb67a01))


### Bug Fixes

* **api:** log unreadable agent-deploy profile at Error ([8f40c71](https://github.com/mctlhq/mctl-api/commit/8f40c71900d987fd4ae45b79e3f04e382e2e532e))
* **api:** log unreadable agent-deploy profile at Error ([1eac6df](https://github.com/mctlhq/mctl-api/commit/1eac6df05890704a446e94b235bf1ed383c8aefd))
* **oauth:** bind wildcard redirect matching to URL path ([f467f4b](https://github.com/mctlhq/mctl-api/commit/f467f4b69d80b8d33325a10246c63bebfcf907e6))

## [4.159.0](https://github.com/mctlhq/mctl-api/compare/4.158.1...4.159.0) (2026-11-14)


### Features

* **glovo:** add the dark basket join API for the basket service ([79547f5](https://github.com/mctlhq/mctl-api/commit/79547f559291aafa195b06f36150d4e8b4529349))
* **glovobasket:** freeze a snapshot on every basket approval binding ([6653466](https://github.com/mctlhq/mctl-api/commit/6653466072cd7f11fd07fdc8013eba03bd26c126))
* **glovo:** dark basket join API and frozen approval snapshots ([fcfdfc2](https://github.com/mctlhq/mctl-api/commit/fcfdfc2b8ac0657ca5f4af13e151a13daac6e59e))
* **helm:** deployApprovalUISecret slot for the deploy approval page ([db4eb87](https://github.com/mctlhq/mctl-api/commit/db4eb87be3cd5839d42dd15abd8e248e169fdde3))
* **helm:** deployApprovalUISecret slot for the deploy approval page ([71c5097](https://github.com/mctlhq/mctl-api/commit/71c5097af44771d1f7b5ed51cb8900626ed9456c))


### Bug Fixes

* **glovo:** count basket join refusals and state rollout limits ([eae5a86](https://github.com/mctlhq/mctl-api/commit/eae5a8669068f0207a5437147bd75173010d1fe1))

## [4.158.1](https://github.com/mctlhq/mctl-api/compare/4.158.0...4.158.1) (2026-11-14)


### Bug Fixes

* **oauth:** accept localhost loopback redirects for CIMD clients ([971a87e](https://github.com/mctlhq/mctl-api/commit/971a87ed3ab63925863c8e4a51cebf4290584b8e))
* **oauth:** accept localhost loopback redirects for CIMD clients ([c10cac7](https://github.com/mctlhq/mctl-api/commit/c10cac7df07272fc16542f584d828b805b8165b5))

## [4.158.0](https://github.com/mctlhq/mctl-api/compare/4.157.0...4.158.0) (2026-11-14)


### Features

* **api:** refuse direct deploys for agent-deploy tenants ([b3774c8](https://github.com/mctlhq/mctl-api/commit/b3774c84f2f01e6eb6ff15bd0155cb05171ff05f))
* **api:** refuse direct deploys for agent-deploy tenants ([a609b91](https://github.com/mctlhq/mctl-api/commit/a609b91bc9f4b485efe84b338da5e31dc2fee5c3))


### Bug Fixes

* **operations:** cap create-tenant names at 31 characters ([3bfe868](https://github.com/mctlhq/mctl-api/commit/3bfe868bde17c66c122cc8bb49503f85f2b75bee))
* **operations:** cap create-tenant names at 31 characters ([3798f34](https://github.com/mctlhq/mctl-api/commit/3798f341f56878dc021fbc396a3085ebc4256eb7))

## [4.157.0](https://github.com/mctlhq/mctl-api/compare/4.156.2...4.157.0) (2026-11-14)


### Features

* **deploy:** digest-bound owner grants for preview apply ([bc10d9f](https://github.com/mctlhq/mctl-api/commit/bc10d9f0c7c9c25d6cc07b2d2dddab0ebd73f09e))
* **deploy:** digest-bound owner grants for preview apply ([3c6cc77](https://github.com/mctlhq/mctl-api/commit/3c6cc778d78ccc1b38a0344eb5159568548e7ba2))
* **deploy:** fresh-login page that decides deploy grants ([b5e3cea](https://github.com/mctlhq/mctl-api/commit/b5e3ceaa564a861131713ef255d1794407acce30))
* **deploy:** fresh-login page that decides deploy grants ([f81c200](https://github.com/mctlhq/mctl-api/commit/f81c2001372f6ed743f919cc5bb43d987a645d45))


### Bug Fixes

* **approvals:** match the requester by principal id on decide ([02c3847](https://github.com/mctlhq/mctl-api/commit/02c3847def033fb936a8510de06c7652adb858a1))
* canonical evidence numbers, trailing JSON, disabled non-humans ([0a05418](https://github.com/mctlhq/mctl-api/commit/0a054186a4050f459f25ea6d22055a1ed157b4f7))
* **deploy:** omit unset apply params from preview-deploy submits ([1e9c9a7](https://github.com/mctlhq/mctl-api/commit/1e9c9a77fcc78b7efcb5c4b2605cdab32db0a16f))
* **deployplan:** open the store on its own DSN, never WORK_ITEMS_DB_URL ([d72d53d](https://github.com/mctlhq/mctl-api/commit/d72d53d7d46cd645255cdba94d7ca7360db96103))
* **deployplan:** open the store on its own DSN, never WORK_ITEMS_DB_URL ([8327ab0](https://github.com/mctlhq/mctl-api/commit/8327ab0e77eecbf9850dd15c554847c7905ba009))
* **deploy:** say what a reject means on the approval page ([0a6330a](https://github.com/mctlhq/mctl-api/commit/0a6330ac536d2097403463bbedc1d8ab0576f2b5))
* gated P3s in support TTL, bridge read grants, work-item grants ([5764ce5](https://github.com/mctlhq/mctl-api/commit/5764ce59b50d2c313fed03f91158552d4ec69b46))
* gated P3s in support TTL, bridge read grants, work-item grants ([28a6d91](https://github.com/mctlhq/mctl-api/commit/28a6d91ee0998eb85f9bb2d92bec7d1b5c8b56ec))
* **incidents:** refuse lifecycle state on create, fail partial evidence ([e1bdbed](https://github.com/mctlhq/mctl-api/commit/e1bdbed8e2ddfdbd8c2fbe12130a8fe46e78f28b))
* **incidents:** refuse lifecycle state on create, fail partial evidence ([6de73a6](https://github.com/mctlhq/mctl-api/commit/6de73a65dcf4c8a4816da970af661b158749650e))

## [4.156.2](https://github.com/mctlhq/mctl-api/compare/4.156.1...4.156.2) (2026-11-14)


### Bug Fixes

* **agentregistry:** fail ListVersions and ListPromotions on read errors ([8eb86c3](https://github.com/mctlhq/mctl-api/commit/8eb86c3198e36ab7c0456d3a074014e14f9c8ec5))
* **api:** read service status in project apps so 404 means absent ([9b9f7bb](https://github.com/mctlhq/mctl-api/commit/9b9f7bb28c7e6814950e208f7253d2babfb386ef))
* **api:** scope service status to the caller's tenant, fail closed ([0e2dcd9](https://github.com/mctlhq/mctl-api/commit/0e2dcd908a83c6da474bd22256bd4089b48c056e))
* **argoarchive:** list steps oldest first and fail partial listings ([4ff0f7b](https://github.com/mctlhq/mctl-api/commit/4ff0f7bcf72e612c69cf5922452ba6071fa92220))
* fail partial reads in argoarchive and agentregistry lists ([bf5f0d9](https://github.com/mctlhq/mctl-api/commit/bf5f0d9bba376678f3236cb29f6e1091e0518bd1))
* **loki:** match the service's logs by exact release, not pod prefix ([6074f87](https://github.com/mctlhq/mctl-api/commit/6074f878c0b053ba85b5d4627e069216bacc92af))
* scope loki logs and service status to the exact tenant service ([7cfa9bd](https://github.com/mctlhq/mctl-api/commit/7cfa9bdef561d2cf3398c718619ac36cc6f90155))
* **securityfindings:** make observation dedup per tenant ([073d466](https://github.com/mctlhq/mctl-api/commit/073d466ee8d29dd3b13752b64bbcbd5b7fa300dc))
* **securityfindings:** make observation dedup per tenant ([09ec2a0](https://github.com/mctlhq/mctl-api/commit/09ec2a0b91edcee59d5d1dda54dbd79062ce6a55))

## [4.156.1](https://github.com/mctlhq/mctl-api/compare/4.156.0...4.156.1) (2026-11-13)


### Bug Fixes

* **api:** scope incident list and summary by tenant in SQL ([828e4ef](https://github.com/mctlhq/mctl-api/commit/828e4ef2d857eadb4e2169dcd419d4c00d1bfed8))
* **api:** scope incident list and summary by tenant in SQL ([1065389](https://github.com/mctlhq/mctl-api/commit/10653895ca96e547241cb0c59cbb84966bddb53a))

## [4.156.0](https://github.com/mctlhq/mctl-api/compare/4.155.0...4.156.0) (2026-11-13)


### Features

* **api:** owner approval page for Glovo basket approvals ([#1006](https://github.com/mctlhq/mctl-api/issues/1006)) ([74fe870](https://github.com/mctlhq/mctl-api/commit/74fe8704e42c57966d33f6bce0a4cf9ccbca2a46))
* **glovo:** basket MCP v1, dark by default ([#1006](https://github.com/mctlhq/mctl-api/issues/1006)) ([5fab877](https://github.com/mctlhq/mctl-api/commit/5fab877f53ce44377f0ae447a24bc8c726fb1756))
* **glovo:** integrate basket MCP with the owner approval page ([f273e43](https://github.com/mctlhq/mctl-api/commit/f273e43121ae758a71e002f37f80b4784a43df9d))
* **glovo:** operator-run schema migrator for the basket canary ([#1006](https://github.com/mctlhq/mctl-api/issues/1006)) ([373e237](https://github.com/mctlhq/mctl-api/commit/373e237823294f832353cacd83ab5a4d6f8e4cd4))
* **helm:** per-host ingress paths, extraPaths and glovoBasketUISecret slot ([73dfaf0](https://github.com/mctlhq/mctl-api/commit/73dfaf03c44daed90a59875c624de177b0101ff4))

## [4.155.0](https://github.com/mctlhq/mctl-api/compare/4.154.0...4.155.0) (2026-11-11)


### Features

* **agents:** issue-394-usage-deterministic-error-when-both-issu ([8d67df7](https://github.com/mctlhq/mctl-api/commit/8d67df7935990e361c16ce059a62a4e2b965d4ef))
* **agents:** issue-568-hardening-p3-follow-ups-from-parameter-c ([722d839](https://github.com/mctlhq/mctl-api/commit/722d83981082e1a07655191eee0e8d9f8e0c8e0d))
* **agents:** issue-568-hardening-p3-follow-ups-from-parameter-c ([fab4777](https://github.com/mctlhq/mctl-api/commit/fab4777eeabc3a3cc0ea8cccc806bc2222f7922e))
* **agents:** issue-680-fix-mcp-usage-summary-follow-ups-from-67 ([1b79afa](https://github.com/mctlhq/mctl-api/commit/1b79afa9fd947b540b3789f32f9537fa7f55f36a))
* **agents:** issue-931-feat-workitems-queue-an-execution-reques ([f72a470](https://github.com/mctlhq/mctl-api/commit/f72a470d1a6ac12eee8ad6223f633adf666dce49))
* **agents:** issue-931-feat-workitems-queue-an-execution-reques ([23734bf](https://github.com/mctlhq/mctl-api/commit/23734bf7284d6f18f9a3acf58e8f930cee791372))
* **agents:** issue-948-feat-automation-define-canonical-automat ([fca64ee](https://github.com/mctlhq/mctl-api/commit/fca64eeb49c6c6acec4f927724b2d3a4d3f5f735))
* **agents:** issue-948-feat-automation-define-canonical-automat ([411047a](https://github.com/mctlhq/mctl-api/commit/411047a032c715c0fa93b748cb62c5bc3b9e6d76))
* **agents:** issue-958-feat-glovo-m1a-1-oauth-resource-audience ([a9ca581](https://github.com/mctlhq/mctl-api/commit/a9ca581424979fcc45009411649c15ebd755038c))
* **agents:** issue-958-feat-glovo-m1a-1-oauth-resource-audience ([7dec674](https://github.com/mctlhq/mctl-api/commit/7dec6747c4fa08cbd3277faeab3e8c9eb782cb6d))
* **agents:** issue-959-feat-glovo-m1a-2-tenant-principal-connec ([352f750](https://github.com/mctlhq/mctl-api/commit/352f7505ca26c0bb851259ac37808e71f7fa8338))
* **agents:** issue-959-feat-glovo-m1a-2-tenant-principal-connec ([2b1b43e](https://github.com/mctlhq/mctl-api/commit/2b1b43eee4d86a0d9775d0426e8c7e0e9251cc6d))
* **agents:** issue-960-feat-glovo-m1a-3-explicit-human-selected ([bbd88cc](https://github.com/mctlhq/mctl-api/commit/bbd88ccbdb9832e738cca7550ad7f58618dffe34))
* **agents:** issue-960-feat-glovo-m1a-3-explicit-human-selected ([7eef7cf](https://github.com/mctlhq/mctl-api/commit/7eef7cfddd05a8956524427c921c9c94a0f3218a))
* **agents:** issue-961-feat-glovo-m1a-4-synthetic-connection-ha ([2391e87](https://github.com/mctlhq/mctl-api/commit/2391e8786cab0168d6cac0473a7f12c057a41434))
* **agents:** issue-961-feat-glovo-m1a-4-synthetic-connection-ha ([2e2e808](https://github.com/mctlhq/mctl-api/commit/2e2e808373571a111684fecc9c60cde29917db6b))
* **agents:** issue-962-feat-assistants-m1-authenticated-cross-n ([eeea203](https://github.com/mctlhq/mctl-api/commit/eeea203f32859707cf96c31d62e8165db3358769))
* **agents:** issue-962-feat-assistants-m1-authenticated-cross-n ([855bcb2](https://github.com/mctlhq/mctl-api/commit/855bcb2ef74ae0069ac17174ef3f079bb2bdbec3))
* **agents:** issue-970-fix-bridge-postgresql-signal-outbox-proo ([53973f3](https://github.com/mctlhq/mctl-api/commit/53973f3d4c07a6b79bcc8d46f268a085d4a53c55))
* **agents:** issue-971-hardening-bridge-lease-token-redaction-e ([8c3d564](https://github.com/mctlhq/mctl-api/commit/8c3d564caac5cd4a088ab3edaba11aa8bae8cc68))
* **agents:** issue-971-hardening-bridge-lease-token-redaction-e ([d18b536](https://github.com/mctlhq/mctl-api/commit/d18b5367dad92b6e88218b6ce73fc54a91ef4e43))
* **agents:** issue-986-feat-bridge-versioned-typed-read-result ([8096b2b](https://github.com/mctlhq/mctl-api/commit/8096b2b74e661caf721a96121ea1e1d3c501bb39))
* **agents:** issue-986-feat-bridge-versioned-typed-read-result ([dd7d02c](https://github.com/mctlhq/mctl-api/commit/dd7d02cac2d821e58e1800333b70395e04abe898))
* **agents:** issue-988-feat-glovo-m1b-1-owner-scoped-order-inde ([52f3c97](https://github.com/mctlhq/mctl-api/commit/52f3c97df1aa27c98d8141a389058ebe2e4446f4))
* **agents:** issue-988-feat-glovo-m1b-1-owner-scoped-order-inde ([0eeadd4](https://github.com/mctlhq/mctl-api/commit/0eeadd4c79f41bb81ff1c940c1aaefeef4ead439))
* **agents:** pin an implementer run token to one grant ([425dd1b](https://github.com/mctlhq/mctl-api/commit/425dd1b55481dc2b677ed4f8e16eebfce07ed649))
* **agents:** pin an implementer run token to one grant ([4649d90](https://github.com/mctlhq/mctl-api/commit/4649d9034cc5c26ce16a33a83e564412a586edaa))
* **api:** add the dark /internal/glovo control-worker routes ([df0ee2a](https://github.com/mctlhq/mctl-api/commit/df0ee2acb8abce18fa84edb4602404ff39a4e9bf))
* **api:** choose the bridge store by probe, one fence installer, proven revocation hook ([d8f7e4d](https://github.com/mctlhq/mctl-api/commit/d8f7e4dcc76774409003b8d4452f6b9dd2de8de1))
* **api:** DevLoop decide page behind a fresh ZITADEL sign-in ([77b9d06](https://github.com/mctlhq/mctl-api/commit/77b9d063a2b7b4a495767e9a1d64061f3404eee1))
* **api:** DevLoop decide page behind a fresh ZITADEL sign-in ([5889e48](https://github.com/mctlhq/mctl-api/commit/5889e48e9e977785295d696b8df11fbf09a4d5f6))
* **api:** mount the join facade routes behind GLOVO_JOIN_ENABLED ([9352168](https://github.com/mctlhq/mctl-api/commit/935216877cd7113c5b6a2cf63fcc1fb4b65a8b84))
* **api:** owner decision of a Glovo order approval ([e0e8041](https://github.com/mctlhq/mctl-api/commit/e0e8041d623cc2c2168835f28f42edc4d46d6534))
* **api:** wire the glovo control routes dark in main ([579c041](https://github.com/mctlhq/mctl-api/commit/579c04191cefd033190b324bfd718f5c95dee23e))
* **auth,api:** Glovo join facade principal and two-way route gate (Refs [#957](https://github.com/mctlhq/mctl-api/issues/957)) ([d05ce49](https://github.com/mctlhq/mctl-api/commit/d05ce49999b6a48ca8c279b34c69168582f0b440))
* **auth:** accept an audience for one named OIDC subject ([a53739d](https://github.com/mctlhq/mctl-api/commit/a53739dc41fc33790193773cb71add785429a5d6))
* **auth:** accept an audience for one named OIDC subject ([9ad6fd8](https://github.com/mctlhq/mctl-api/commit/9ad6fd86c78389e9d171735fa3fdff322fea2068))
* **auth:** add read-only shepherd run token scope ([2c485a6](https://github.com/mctlhq/mctl-api/commit/2c485a6d4de942dced18ab88588c5684c4a85855))
* **auth:** add read-only shepherd run token scope ([658b5c6](https://github.com/mctlhq/mctl-api/commit/658b5c65b36e4e3d80be21654ced7d9e4d691b0b))
* **auth:** add the Glovo control-worker principal, with no verifier ([2795e1b](https://github.com/mctlhq/mctl-api/commit/2795e1b5421c317c1250cf0a720a60d8aa3cc48b))
* **auth:** orchestrator principal that may only start DevLoop ([332fa4f](https://github.com/mctlhq/mctl-api/commit/332fa4fdc99e808e7922b40fdc312223730e5fa8))
* **auth:** orchestrator principal that may only start DevLoop ([d7a0205](https://github.com/mctlhq/mctl-api/commit/d7a0205ab9cd7e2f8f277e970791851a096e9797))
* **bridge:** add explicitly authorized bounded legacy-result scrub CLI ([#971](https://github.com/mctlhq/mctl-api/issues/971)) ([8ab22c5](https://github.com/mctlhq/mctl-api/commit/8ab22c5f99a91c48b5e3545f8554772a40145ae6))
* **bridge:** expose bounded expiry sweep counters through Prometheus ([#971](https://github.com/mctlhq/mctl-api/issues/971)) ([aa4db28](https://github.com/mctlhq/mctl-api/commit/aa4db288377146f6443be332ebbe3619bbc335fa))
* **bridge:** PreLock hook on WriteFence so the fence locks before the command row ([ed2c9a9](https://github.com/mctlhq/mctl-api/commit/ed2c9a9a875aff8b116f2e35f425001a619ff3e6))
* **bridge:** read the terminal triple of a Glovo command ([66eb8d0](https://github.com/mctlhq/mctl-api/commit/66eb8d08f6929608233118ebfead75edbacb880d))
* **bridge:** runtime-role schema, store and revocation hook for Glovo ([c753757](https://github.com/mctlhq/mctl-api/commit/c753757eeb7db8aa454f75eeb710c240b66e61e8))
* **glovo:** add the closed control gate and dispatch TTL fixture seam ([d236e5b](https://github.com/mctlhq/mctl-api/commit/d236e5b852f7c18f04ddf270808a5f017a8aa452))
* **glovo:** add the control dispatcher, reconcile table and one-database proof ([797ae4e](https://github.com/mctlhq/mctl-api/commit/797ae4e57dd9c312e5719850d6af06c3496e9d22))
* **glovo:** control and worker dispatch, dark (M1b-3, PR-B of [#985](https://github.com/mctlhq/mctl-api/issues/985)) ([675dff7](https://github.com/mctlhq/mctl-api/commit/675dff75dad506e957dfbaf23f34b7fa70aadd47))
* **glovo:** join facade HTTP routes ([4d19ecc](https://github.com/mctlhq/mctl-api/commit/4d19ecc5864504ea9b52cba01104ef08c9688119))
* **glovo:** join facade OpenAPI, docs, wire goldens and seam tests ([40375b7](https://github.com/mctlhq/mctl-api/commit/40375b796ce0b69f134133403a08fb180b0e861e))
* **glovojoin:** add ApplySchema for the four join tables ([4138c89](https://github.com/mctlhq/mctl-api/commit/4138c898e71ec5789ce6acfc9e1ff58a660c99e5)), closes [#957](https://github.com/mctlhq/mctl-api/issues/957)
* **glovojoin:** add ControlStartTx, the read of the workflow-start record ([15915b2](https://github.com/mctlhq/mctl-api/commit/15915b24b94affd943d7b6268d0e3f0bb23aedf8)), closes [#957](https://github.com/mctlhq/mctl-api/issues/957)
* **glovojoin:** approval TTL seam behind the fixture tag (Refs [#957](https://github.com/mctlhq/mctl-api/issues/957)) ([eec8b2c](https://github.com/mctlhq/mctl-api/commit/eec8b2ca8cd07ff54d64d8a9126805ed2baa865b))
* **glovojoin:** freeze the facade wire contract v1alpha1 (Refs [#957](https://github.com/mctlhq/mctl-api/issues/957)) ([afb2803](https://github.com/mctlhq/mctl-api/commit/afb2803fec4573b3178cd4e565cad06c80872f4d))
* **glovojoin:** Glovo join facade remainder of [#957](https://github.com/mctlhq/mctl-api/issues/957) (draft, dark) ([081bd6b](https://github.com/mctlhq/mctl-api/commit/081bd6b7dcdb688a329497c02b4323be421a0bac))
* **glovojoin:** history, preview and basket reads through the ReadBridge ([cc6b5d6](https://github.com/mctlhq/mctl-api/commit/cc6b5d603f6f51092b6f0a06ae859868152f1ade)), closes [#957](https://github.com/mctlhq/mctl-api/issues/957)
* **glovojoin:** join schema and ControlStartTx ([#957](https://github.com/mctlhq/mctl-api/issues/957) A14) ([dc55930](https://github.com/mctlhq/mctl-api/commit/dc55930c22faa6992f11ec6d6485b12f7d279484))
* **glovojoin:** order status mapping, readiness and control-start dispatcher ([f792468](https://github.com/mctlhq/mctl-api/commit/f79246831da35edbaa482c3baa0bd97536af6e83)), closes [#957](https://github.com/mctlhq/mctl-api/issues/957)
* **glovojoin:** prepare flow with workflow-start outbox row ([1180ced](https://github.com/mctlhq/mctl-api/commit/1180ced421c26bd733dd3b75d975fb7e362f2a1a)), closes [#957](https://github.com/mctlhq/mctl-api/issues/957)
* **glovojoin:** ReadBridge seam, payload mapping and preview store ([9c212a7](https://github.com/mctlhq/mctl-api/commit/9c212a790346f855ccfbd0443d24bf4154b1ccc9)), closes [#957](https://github.com/mctlhq/mctl-api/issues/957)
* **glovojoin:** SubjectVerifier and server-side scope refs (Refs [#957](https://github.com/mctlhq/mctl-api/issues/957)) ([05a5336](https://github.com/mctlhq/mctl-api/commit/05a533633c1e013d7d87523666883523a22739cc))
* **glovo:** receipt fence, audit, sweeper and readiness ([#989](https://github.com/mctlhq/mctl-api/issues/989) tasks 7-9) ([4728fa0](https://github.com/mctlhq/mctl-api/commit/4728fa030d9f19e40a0cc39a7bd85dadcbcdc05a))
* **glovo:** single authoritative approval ledger ([#989](https://github.com/mctlhq/mctl-api/issues/989)) ([0e8d46d](https://github.com/mctlhq/mctl-api/commit/0e8d46d0fa5dcace6ea377ce09701e09fae5127a))
* **governance:** resource_owner basis and Glovo owner-approval policy ([95629cd](https://github.com/mctlhq/mctl-api/commit/95629cd62fe15cd264d58c73ac59014cd68d1d60))
* **mcp:** enable review assertion on the shared portal ([4ddd995](https://github.com/mctlhq/mctl-api/commit/4ddd99590b8718bc9428f350025ae14494e9ad70))
* **mcp:** enable review assertion on the shared portal ([30ae621](https://github.com/mctlhq/mctl-api/commit/30ae62195d9308bfcc1675a92a9d0af03289d684))
* **mcp:** read a DevLoop's approval grant by workflow id ([a0d4f0e](https://github.com/mctlhq/mctl-api/commit/a0d4f0e3195cd732c5bfb9b9d19b7d94ab5ebcb1))
* **mcp:** read a DevLoop's approval grant by workflow id ([1dde2bd](https://github.com/mctlhq/mctl-api/commit/1dde2bd579506d23df549c91a485abce6a1514dd))
* **workitems:** apply the generic work-items DDL under a migration role ([d2cca35](https://github.com/mctlhq/mctl-api/commit/d2cca35a4a0a6521c823590d528f53fcdbf2542d))
* **workitems:** generic approval paths refuse Glovo kinds ([20a3f0c](https://github.com/mctlhq/mctl-api/commit/20a3f0c2ace86c9c7ffd368d1a59628df10023c2))
* **workitems:** Glovo action kind, states and intent hash ([a40f2c6](https://github.com/mctlhq/mctl-api/commit/a40f2c62a30a51d113f2021add5a7d6debd41d21))
* **workitems:** Glovo approval schema, execution binding and tx-aware store ([beab5a7](https://github.com/mctlhq/mctl-api/commit/beab5a7ef8d97e3d9734d3c945520a7d9395e476))
* **workitems:** VerifyGlovoApprovalSchema start-up proof ([f0a6442](https://github.com/mctlhq/mctl-api/commit/f0a6442fe311cace28201358a3099e5b00ece636))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-931-feat-workitems-queue-an-execution-reques ([524acf6](https://github.com/mctlhq/mctl-api/commit/524acf6cfb2f3d2074e07a8cb7a2d5ec49529847))
* **agents:** address P1/P2 codex findings on issue-931-feat-workitems-queue-an-execution-reques ([99325ae](https://github.com/mctlhq/mctl-api/commit/99325aededbc2bc8bcf830b42fb5c0c30bdeffd5))
* **agents:** address P1/P2 codex findings on issue-931-feat-workitems-queue-an-execution-reques ([b44d007](https://github.com/mctlhq/mctl-api/commit/b44d0075aa3fb22fb0d6c83b3d79cc24f0081f74))
* **agents:** address P1/P2 codex findings on issue-948-feat-automation-define-canonical-automat ([c0d8918](https://github.com/mctlhq/mctl-api/commit/c0d8918d301b7789e84db3879e4b1e0711c814d8))
* **agents:** address P1/P2 codex findings on issue-958-feat-glovo-m1a-1-oauth-resource-audience ([9c67a1d](https://github.com/mctlhq/mctl-api/commit/9c67a1dd5a24c77a92f5e1d90053361295e0ade6))
* **agents:** address P1/P2 codex findings on issue-961-feat-glovo-m1a-4-synthetic-connection-ha ([5373f91](https://github.com/mctlhq/mctl-api/commit/5373f910351fdd655161b32fd583d15e86b0611d))
* **agents:** address P1/P2 codex findings on issue-962-feat-assistants-m1-authenticated-cross-n ([48405b1](https://github.com/mctlhq/mctl-api/commit/48405b1716a26d59230b0b9e3515a24b69666e4c))
* **agents:** address P1/P2 codex findings on issue-962-feat-assistants-m1-authenticated-cross-n ([12c5f59](https://github.com/mctlhq/mctl-api/commit/12c5f594bb76f8f3439db8dfe2b0dfbe4840dffd))
* **agents:** address P1/P2 codex findings on issue-986-feat-bridge-versioned-typed-read-result ([6884e9a](https://github.com/mctlhq/mctl-api/commit/6884e9a2844458eccb4bd768ceb7801242b562ce))
* **agents:** address P1/P2 codex findings on issue-986-feat-bridge-versioned-typed-read-result ([4998ef1](https://github.com/mctlhq/mctl-api/commit/4998ef15dce502b17d82c83f223b3b56a3451884))
* **agents:** issue-394-usage-deterministic-error-when-both-issu ([3e795c3](https://github.com/mctlhq/mctl-api/commit/3e795c339c83203d7075907857b43f89ac6ee415))
* **agents:** issue-680-fix-mcp-usage-summary-follow-ups-from-67 ([8dadc0a](https://github.com/mctlhq/mctl-api/commit/8dadc0ae90b9aecdf058fb87f8b667215589196e))
* **agents:** issue-970-fix-bridge-postgresql-signal-outbox-proo ([5cf049c](https://github.com/mctlhq/mctl-api/commit/5cf049cd3b60a31d47b6af86cb03b981a078aa6b))
* **api:** audit and type ExecuteOperation validation refusals ([#760](https://github.com/mctlhq/mctl-api/issues/760)) ([09535fb](https://github.com/mctlhq/mctl-api/commit/09535fb062d168e5c5ecd456ed8b702e6bfc3570))
* **api:** audit input validation refusals without leaking secret values ([48dbe91](https://github.com/mctlhq/mctl-api/commit/48dbe9110923bf91bc3d6944a99d1fe859374f98))
* **api:** do not treat base64 padding as a secret fragment in validation-denied audit (Refs [#760](https://github.com/mctlhq/mctl-api/issues/760)) ([98b636f](https://github.com/mctlhq/mctl-api/commit/98b636fba352ec9772b683618d76c718c4417c2e))
* **api:** orchestrator never restarts an abandoned DevLoop ([5b0aedf](https://github.com/mctlhq/mctl-api/commit/5b0aedf0882e94993b6b88f9805506660372427d))
* **api:** record dockerfile_path in CI deploy denial audit ([5f60792](https://github.com/mctlhq/mctl-api/commit/5f607922b364f0f353540a34feedf5eb14240a55))
* **api:** record dockerfile_path in the CI deploy denial audit ([#532](https://github.com/mctlhq/mctl-api/issues/532)) ([1b19243](https://github.com/mctlhq/mctl-api/commit/1b1924307c236dfef9e43730a668cb5d607dcf27))
* **api:** record refusal code in a dedicated audit field, not Parameters (Refs [#760](https://github.com/mctlhq/mctl-api/issues/760)) ([486aaa4](https://github.com/mctlhq/mctl-api/commit/486aaa424ba0ed713a838507800355087564985a))
* **api:** remove equals-only exemption from validation-denied audit scrubber (Refs [#760](https://github.com/mctlhq/mctl-api/issues/760)) ([ed5abae](https://github.com/mctlhq/mctl-api/commit/ed5abaed666127e62044e17944c33bb6088e9dcb))
* **api:** require Authz for the decide page, clearer refusals ([79caa64](https://github.com/mctlhq/mctl-api/commit/79caa6463278b2376ef7bc04ea114c99285da399))
* **api:** scrub secret KEY=value fragments from validation-denied audit row ([#760](https://github.com/mctlhq/mctl-api/issues/760)) ([3cb7949](https://github.com/mctlhq/mctl-api/commit/3cb7949fe82199e4c2c1478e5b847e664d96c6bd))
* **api:** separate audit refusal codes from input parameters ([d8e379a](https://github.com/mctlhq/mctl-api/commit/d8e379aeff72fcaffc5ac0900e7d5437b23e1aa8))
* **api:** skip whitespace-only fragments in validation-denied audit scrubber (Refs [#760](https://github.com/mctlhq/mctl-api/issues/760)) ([d97ecfc](https://github.com/mctlhq/mctl-api/commit/d97ecfc410c524ed42730e2cfa4db399f9637f84))
* **api:** test the hook decision sequence and run the proof only behind the gate ([f4b5c11](https://github.com/mctlhq/mctl-api/commit/f4b5c1146c0068930d5720675c18d1ad64d62932))
* **auth:** allow subject_audiences only with the sub claim ([cf894c2](https://github.com/mctlhq/mctl-api/commit/cf894c2fde1e616214f6167510fbac9533ff37c6))
* **auth:** exact repo match and one audit row per orchestrator call ([759c276](https://github.com/mctlhq/mctl-api/commit/759c276e4c80dbbfe6f40f2a9666954dbda5c41b))
* **auth:** refuse a padded subject_audiences value ([f708f04](https://github.com/mctlhq/mctl-api/commit/f708f0439db0d9cebba60556f3c74672bff42c9c))
* **auth:** refuse a padded subject_audiences value ([c1b424f](https://github.com/mctlhq/mctl-api/commit/c1b424ff4b9f42d89117943c483d067a50a67d9e))
* **bridge:** drop AUDIT_DB_URL fallback for the bridge store ([abe6c73](https://github.com/mctlhq/mctl-api/commit/abe6c73cd25b591090f4237821bde3d918aabcdd))
* **bridge:** drop AUDIT_DB_URL fallback for the bridge store ([070d6b6](https://github.com/mctlhq/mctl-api/commit/070d6b64e16ed1b776ece98de0029f321445aa55))
* **bridge:** enforce basket rules and test submit bindings ([#986](https://github.com/mctlhq/mctl-api/issues/986) follow-up) ([05dfc23](https://github.com/mctlhq/mctl-api/commit/05dfc23c4d3f7b9f1e4be0b7a4909e2ec3f581e7))
* **bridge:** enforce basket rules and test submit bindings ([#995](https://github.com/mctlhq/mctl-api/issues/995) follow-up) ([9c01c5f](https://github.com/mctlhq/mctl-api/commit/9c01c5fc1d0a4a44fba6c45a84b197bbadc6eb96))
* **bridge:** lock open commands in byte order ([3dddef3](https://github.com/mctlhq/mctl-api/commit/3dddef30a58e4b5cd20b1fa850e282e387599772))
* **bridge:** observe expiry backlog failures and ignore shutdown cancellation ([#971](https://github.com/mctlhq/mctl-api/issues/971)) ([e09c5f8](https://github.com/mctlhq/mctl-api/commit/e09c5f8a10d7089d73597140be847b07402a062e))
* **bridge:** open maintenance store without any DDL ([#971](https://github.com/mctlhq/mctl-api/issues/971)) ([246b72e](https://github.com/mctlhq/mctl-api/commit/246b72eebbd6a030d4fd656431c9dc6708bc58c5))
* **bridge:** report basket server faults as internal, not invalid_document ([0aac452](https://github.com/mctlhq/mctl-api/commit/0aac452ed39030f67801a28140abbab3c58a9bff))
* **bridge:** report basket server faults as internal, not invalid_document ([ee28143](https://github.com/mctlhq/mctl-api/commit/ee281437b0a675bd6514a1f100a3d24e06f200d5))
* **bridge:** use DDL-free scrub and account for committed batches ([#971](https://github.com/mctlhq/mctl-api/issues/971)) ([3024c0d](https://github.com/mctlhq/mctl-api/commit/3024c0d030a4738e1fabe59492f1ff3656dafd96))
* **ci:** fix failing required checks on issue-971-hardening-bridge-lease-token-redaction-e ([64bb10f](https://github.com/mctlhq/mctl-api/commit/64bb10ff125ca3cb3eff00ea626e9ea335940ea1))
* **deps:** build with Go 1.26.11 / 1.27.4 (GO-2026-6859) ([a5b9ef9](https://github.com/mctlhq/mctl-api/commit/a5b9ef9cf0f880f28b841033a8b2a6d9563ce050))
* **deps:** build with Go 1.26.11 / 1.27.4 (GO-2026-6859) ([9e03ac9](https://github.com/mctlhq/mctl-api/commit/9e03ac9cee1260a9b9a4a61e6ee25996b33010ca))
* **glovo:** bound the live membership read and refuse a short freshness window early ([55bb50d](https://github.com/mctlhq/mctl-api/commit/55bb50d99ef854d6c7b6577e156a027f65956d35))
* **glovo:** drop the doubled separator in unavailable reasons ([0560ae2](https://github.com/mctlhq/mctl-api/commit/0560ae21222ed0caf3731efa3d2296c727acdf90))
* **glovo:** facade connect issues no handoff; lint and test gaps ([be92f62](https://github.com/mctlhq/mctl-api/commit/be92f6282a23172c4f4058aca7eb9870f31f53f1))
* **glovo:** fence conditions 4 and 5 need real signals, not labels ([29661c2](https://github.com/mctlhq/mctl-api/commit/29661c2985e649b3aafcd9e4eb1d89308a0f8853))
* **glovo:** filter terminal commands in the sweeper query, match Refusal by code ([eeea659](https://github.com/mctlhq/mctl-api/commit/eeea65940c2a84862a6df1a3af76e12de8b0bd07))
* **glovojoin:** bind prepare to the subject's install, refresh re-issued refs ([a2c6c95](https://github.com/mctlhq/mctl-api/commit/a2c6c953aa3af4355d8a9b57e305b799903b7215))
* **glovojoin:** close the NULL fingerprint hole and harden the join schema ([b560afc](https://github.com/mctlhq/mctl-api/commit/b560afc1a7efb93bdcc31cd8787f29e861d7e01b)), closes [#957](https://github.com/mctlhq/mctl-api/issues/957)
* **glovo:** refuse an unfenced command permanently and release PreLock state ([8f246ce](https://github.com/mctlhq/mctl-api/commit/8f246cef5a1daa868c08bf4a91b5d2f75008dd17))
* **glovo:** satisfy golangci-lint errcheck and gosec on the slice ([94936aa](https://github.com/mctlhq/mctl-api/commit/94936aaf6cdadfd89b924c73baaa16b8d40492a4))
* **jcs:** bound hex4 parse to 16 bits instead of suppressing ([ae32df4](https://github.com/mctlhq/mctl-api/commit/ae32df4649c81eebc23269c7468814ec9b8cb390))
* **loki:** bound the upstream error body read and echoed in errors ([69ef340](https://github.com/mctlhq/mctl-api/commit/69ef34033d499ae7f63008caf0a6f42499aaab2e))
* **loki:** bound upstream error body reads and error text ([0fa8d82](https://github.com/mctlhq/mctl-api/commit/0fa8d823b7b9d51c89a8c8f707bf899d349b6945))
* **mcp:** name the decided digest for an already approved grant ([fcfe6a9](https://github.com/mctlhq/mctl-api/commit/fcfe6a97568847a76e47ead2e583ef68cb0e43b2))
* **workitems:** treat a typed-nil Reader as not ready in the decisions route ([26db262](https://github.com/mctlhq/mctl-api/commit/26db26259b7e4ab757706f0b21355710ddba0592))


### Performance Improvements

* **workitems:** index the spent action approval lookup ([04b1209](https://github.com/mctlhq/mctl-api/commit/04b12092fecaf4294f8537fd20699b91fa068a9f))
* **workitems:** index the spent action approval lookup ([facd7ab](https://github.com/mctlhq/mctl-api/commit/facd7abba25ef39bf1438a0e05eca567042d73ff))

## [4.154.0](https://github.com/mctlhq/mctl-api/compare/4.153.0...4.154.0) (2026-11-03)


### Features

* **auth:** add implement agent scope and exchange template ([911302a](https://github.com/mctlhq/mctl-api/commit/911302a0afc96cbb859f212c1729f2234c1321ec))
* **operations:** gate submit-creates-execution behind a default-off switch ([5bb806a](https://github.com/mctlhq/mctl-api/commit/5bb806a983815a36192b68474d56d7599ccd18f0))
* **operations:** submitter creates the investigate execution first ([be3e2f3](https://github.com/mctlhq/mctl-api/commit/be3e2f363615d5c7eeaa116fb6a5bb713240c6fa))
* **operations:** submitter creates the investigate execution first ([051a4aa](https://github.com/mctlhq/mctl-api/commit/051a4aa6823921801089af73175e4aa6946beed4))


### Bug Fixes

* **operations:** keep request values in submit cleanup, scope MCP wording ([a1d898f](https://github.com/mctlhq/mctl-api/commit/a1d898fb27dc4e092a980517d75a7a1022d70917))
* **operations:** parse the submit switch once, end certain-miss executions ([d826465](https://github.com/mctlhq/mctl-api/commit/d826465b0e7126efdc3efb5cc2b8c9c68b466ccb))

## [4.153.0](https://github.com/mctlhq/mctl-api/compare/4.152.0...4.153.0) (2026-11-03)


### Features

* **agents:** issue-917-feat-review-enable-autonomous-worker-rec ([de308b4](https://github.com/mctlhq/mctl-api/commit/de308b43023bd74906d2924ef919c613ca24eec1))

## [4.152.0](https://github.com/mctlhq/mctl-api/compare/4.151.0...4.152.0) (2026-11-02)


### Features

* **approvals:** execution-bound action approvals for agent run tokens ([823844a](https://github.com/mctlhq/mctl-api/commit/823844aef2cbbe3d31e0b298a54dfd3d5df9ffd6))

## [4.151.0](https://github.com/mctlhq/mctl-api/compare/4.150.2...4.151.0) (2026-11-02)


### Features

* **agents:** issue-896-feat-review-authoritative-attempt-proven ([4980d8a](https://github.com/mctlhq/mctl-api/commit/4980d8a727b2944755031942f12a1c86a03cabce))
* **review:** accept we_&lt;uuid&gt; execution ids in Tier B ([431e42d](https://github.com/mctlhq/mctl-api/commit/431e42dbdcc8c5196fddf2e482a1e2e216b2ed1f))
* **review:** accept we_&lt;uuid&gt; execution ids in Tier B ([9435c0f](https://github.com/mctlhq/mctl-api/commit/9435c0f30a84d9c71188fd25aa1a6d6c2418e3c4))


### Bug Fixes

* **review:** prove execution provenance guards and point worker enablement at [#917](https://github.com/mctlhq/mctl-api/issues/917) ([d6da234](https://github.com/mctlhq/mctl-api/commit/d6da23435d5208b551ce24051a99f48c20946665))
* **review:** prove the execution provenance guards and point worker enablement at [#917](https://github.com/mctlhq/mctl-api/issues/917) ([e793c71](https://github.com/mctlhq/mctl-api/commit/e793c71daf200150a03e6a5670b3af0858f4eceb))

## [4.150.2](https://github.com/mctlhq/mctl-api/compare/4.150.1...4.150.2) (2026-11-02)


### Bug Fixes

* **erpact:** hide the CLO bench host from the site list ([9b03f09](https://github.com/mctlhq/mctl-api/commit/9b03f0923830a83e624df31a977e0c48c504377c))
* **erpact:** hide the CLO bench host from the site list ([67863e7](https://github.com/mctlhq/mctl-api/commit/67863e7b8393efb3795434fb375c00bce9a140e8))

## [4.150.1](https://github.com/mctlhq/mctl-api/compare/4.150.0...4.150.1) (2026-11-02)


### Bug Fixes

* **erpact:** do not double the erpact- prefix for migrated sites ([2f3d200](https://github.com/mctlhq/mctl-api/commit/2f3d200215c910700e096f1623c46fb3e42e1310))
* **erpact:** do not double the erpact- prefix for migrated sites ([449b97b](https://github.com/mctlhq/mctl-api/commit/449b97bc89a8055f8aac6d9cfbd55fd779a19ca7))

## [4.150.0](https://github.com/mctlhq/mctl-api/compare/4.149.0...4.150.0) (2026-11-01)


### Features

* **agents:** issue-897-feat-review-durable-manual-review-receip ([33b292e](https://github.com/mctlhq/mctl-api/commit/33b292e2d99f1d0f0e901b2b051faf917076d227))
* **agents:** issue-897-feat-review-durable-manual-review-receip ([f49b4ba](https://github.com/mctlhq/mctl-api/commit/f49b4baa472bfe71798f21d5997f29ebef68cd0e))

## [4.149.0](https://github.com/mctlhq/mctl-api/compare/4.148.0...4.149.0) (2026-11-01)


### Features

* **agents:** issue-869-feat-governance-bind-direct-human-decisi ([69c9af2](https://github.com/mctlhq/mctl-api/commit/69c9af27bc112b2fcb0af2a5453a7db150947afa))
* **agents:** issue-869-feat-governance-bind-direct-human-decisi ([9de9506](https://github.com/mctlhq/mctl-api/commit/9de9506a3bf8aed66dccdfeac4f1e58cc4a44887))


### Bug Fixes

* **api:** refuse a bound DevLoop approve when no grant exists ([3487bdb](https://github.com/mctlhq/mctl-api/commit/3487bdb490456521751656d1c999f83551be773c))

## [4.148.0](https://github.com/mctlhq/mctl-api/compare/4.147.0...4.148.0) (2026-11-01)


### Features

* **agents:** issue-895-feat-review-tier-b-adapter-for-version-b ([80b7f78](https://github.com/mctlhq/mctl-api/commit/80b7f782f3cb8427bc5b2cf6d1cefb198b7e7916))
* **agents:** issue-895-feat-review-tier-b-adapter-for-version-b ([157581e](https://github.com/mctlhq/mctl-api/commit/157581e40ab0ac86a345ed3fa57b8909daf29d6f))


### Bug Fixes

* **reviewreceipts:** clear lint findings, fail closed on unknown outcome, pin vectors sha256 ([10f00e6](https://github.com/mctlhq/mctl-api/commit/10f00e6f4474ccf2c2be66c018226200e1832b0a))
* **reviewreceipts:** index loops in the remaining gate range copies ([47d7b8d](https://github.com/mctlhq/mctl-api/commit/47d7b8d8e35f941884df3fd3fd81a7e1fc728de2))

## [4.147.0](https://github.com/mctlhq/mctl-api/compare/4.146.0...4.147.0) (2026-11-01)


### Features

* **agents:** issue-871-feat-mcp-bind-execution-to-readable-inte ([7695090](https://github.com/mctlhq/mctl-api/commit/7695090725d22f75b4b36ec7f713cd64098454b2))
* **agents:** issue-871-feat-mcp-bind-execution-to-readable-inte ([3a2e897](https://github.com/mctlhq/mctl-api/commit/3a2e89724a69b20de312e45aa184b0dcb9d79601))


### Bug Fixes

* **work-items:** scope the provenance join to the item ([0b43ba2](https://github.com/mctlhq/mctl-api/commit/0b43ba27636329466dd57c908b72a6dad7a1a6f3))

## [4.146.0](https://github.com/mctlhq/mctl-api/compare/4.145.0...4.146.0) (2026-11-01)


### Features

* **operations:** declare resume provenance on investigate ([435416e](https://github.com/mctlhq/mctl-api/commit/435416e7cc9968c62c76877b9b0c8b2615f5e6c9))
* **operations:** declare resume provenance on investigate ([dd8097b](https://github.com/mctlhq/mctl-api/commit/dd8097b21beac3ac528d4274556f60b60febabee))

## [4.145.0](https://github.com/mctlhq/mctl-api/compare/4.144.0...4.145.0) (2026-10-31)


### Features

* **agents:** issue-880-security-mcp-decide-whether-scoped-agent ([493107e](https://github.com/mctlhq/mctl-api/commit/493107e797837d0332d2c998e3abdfe082812875))
* **agents:** issue-880-security-mcp-decide-whether-scoped-agent ([38b9f4f](https://github.com/mctlhq/mctl-api/commit/38b9f4fcd851a960305d033bc5fbe5a6e69c5e4f))


### Bug Fixes

* **auth:** apply the intents route deny to every agent scope ([48578a0](https://github.com/mctlhq/mctl-api/commit/48578a03ad35e34bfcd01af88b68f542c93b6317))

## [4.144.0](https://github.com/mctlhq/mctl-api/compare/4.143.0...4.144.0) (2026-10-31)


### Features

* **agents:** issue-883-feat-workitems-record-server-derived-cli ([e894a3e](https://github.com/mctlhq/mctl-api/commit/e894a3e1587e1b442883f3e6eb0fd550f3e51f66))
* **agents:** issue-883-feat-workitems-record-server-derived-cli ([b85ce35](https://github.com/mctlhq/mctl-api/commit/b85ce3543aa62b45321458411fc314d8c549db0a))

## [4.143.0](https://github.com/mctlhq/mctl-api/compare/4.142.0...4.143.0) (2026-10-31)


### Features

* **agents:** issue-868-feat-mcp-create-workitems-and-append-rea ([2d6d364](https://github.com/mctlhq/mctl-api/commit/2d6d3642eed9980362050a7690b35ecd8159d00c))
* **agents:** issue-868-feat-mcp-create-workitems-and-append-rea ([480a431](https://github.com/mctlhq/mctl-api/commit/480a431df8547a3c6716e66dcff1398d692849d5))

## [4.142.0](https://github.com/mctlhq/mctl-api/compare/4.141.0...4.142.0) (2026-10-31)


### Features

* **agentregistry:** Telegram assistant catalog over the v1alpha2 store ([e6436a0](https://github.com/mctlhq/mctl-api/commit/e6436a06b58872990d304cb8ea35888c393e6810))
* **agentregistry:** Telegram assistant catalog over the v1alpha2 store ([5d4e9da](https://github.com/mctlhq/mctl-api/commit/5d4e9da19ca849048ec13290bb9cb35debf10dc5))

## [4.141.0](https://github.com/mctlhq/mctl-api/compare/4.140.0...4.141.0) (2026-10-30)


### Features

* **agents:** issue-872-feat-deploy-implement-the-accepted-866-d ([99f394d](https://github.com/mctlhq/mctl-api/commit/99f394d20c8f0eacc455a3cb7f2f1f7acf35299d))
* **agents:** issue-872-feat-deploy-implement-the-accepted-866-d ([48a4b69](https://github.com/mctlhq/mctl-api/commit/48a4b69c392331e41e674fe2493d12e9c9d9747f))


### Bug Fixes

* **deploy:** redact every Vault path key and fix review findings ([2400c1f](https://github.com/mctlhq/mctl-api/commit/2400c1f1ed6aa6a24c7c769fd16b59c98ee3ceb9))

## [4.140.0](https://github.com/mctlhq/mctl-api/compare/4.139.0...4.140.0) (2026-10-29)


### Features

* **agents:** issue-860-fix-logs-a-failed-loki-query-is-returned ([4d6431c](https://github.com/mctlhq/mctl-api/commit/4d6431c5b33491397e5b5149ddd3f51e95632aae))


### Bug Fixes

* **agents:** issue-860-fix-logs-a-failed-loki-query-is-returned ([0e885c7](https://github.com/mctlhq/mctl-api/commit/0e885c7f14b27104e7d26e951dd73bec6d2effa8))
* **logs:** classify an expired request deadline as a timeout ([0c8c297](https://github.com/mctlhq/mctl-api/commit/0c8c297e010bc0ffc8b5fdb4ac0fba399d13421b))

## [4.139.0](https://github.com/mctlhq/mctl-api/compare/4.138.1...4.139.0) (2026-10-29)


### Features

* **agents:** issue-859-fix-workload-unknown-service-and-expired ([5fb83ff](https://github.com/mctlhq/mctl-api/commit/5fb83ff1a1079dbdaccb8f1360df4bfc8eca87e5))


### Bug Fixes

* **agents:** issue-859-fix-workload-unknown-service-and-expired ([e615f9b](https://github.com/mctlhq/mctl-api/commit/e615f9bc589807492ce9b2f36b8b2920b2f82cc7))
* **workload:** drop preview prefix check, fix lint, describe retention ([90140bd](https://github.com/mctlhq/mctl-api/commit/90140bd65f9a9c703a02499e433941167210ae1e))

## [4.138.1](https://github.com/mctlhq/mctl-api/compare/4.138.0...4.138.1) (2026-10-28)


### Bug Fixes

* **auth:** validate the support resource and order refresh checks ([25cc6e3](https://github.com/mctlhq/mctl-api/commit/25cc6e38b9047aa62fd7e6a04a862e7695f84ad7)), closes [#851](https://github.com/mctlhq/mctl-api/issues/851)
* **mcp:** refuse a support call with no user before the tenant check ([0832f48](https://github.com/mctlhq/mctl-api/commit/0832f489bd1e8d4811b1e15fa136ccbffc3fc486)), closes [#854](https://github.com/mctlhq/mctl-api/issues/854)
* support follow-ups from the [#850](https://github.com/mctlhq/mctl-api/issues/850) and [#853](https://github.com/mctlhq/mctl-api/issues/853) reviews ([fccb4e3](https://github.com/mctlhq/mctl-api/commit/fccb4e3e98d13194a7145c8cc0d6b182f39241f5))

## [4.138.0](https://github.com/mctlhq/mctl-api/compare/4.137.0...4.138.0) (2026-10-28)


### Features

* **agents:** issue-852-s2f-mctl-ask-support-forwards-a-support ([9ac4d7e](https://github.com/mctlhq/mctl-api/commit/9ac4d7ee2523208c8e3a20822eb2e38fb76afda9))
* **agents:** issue-852-s2f-mctl-ask-support-forwards-a-support ([907bcdc](https://github.com/mctlhq/mctl-api/commit/907bcdc20506d0d4742e11b56f87f4b0492187fb))

## [4.137.0](https://github.com/mctlhq/mctl-api/compare/4.136.0...4.137.0) (2026-10-28)


### Features

* add spike issue form with intake labels ([1926fcf](https://github.com/mctlhq/mctl-api/commit/1926fcfc968c7b0b34596ac95869239e1064aa4a))
* add spike issue form with intake labels ([24b3b99](https://github.com/mctlhq/mctl-api/commit/24b3b99e8ddd90ab3c4168d23601a4246e2358b3))
* **agents:** issue-849-s2a-audience-bound-access-tokens-for-sup ([0f499a6](https://github.com/mctlhq/mctl-api/commit/0f499a60118a4366630b47168d1532c359936bbd))
* **agents:** issue-849-s2a-audience-bound-access-tokens-for-sup ([99f7579](https://github.com/mctlhq/mctl-api/commit/99f7579c5f902c0e27eb6341169c81747e803c93))

## [4.136.0](https://github.com/mctlhq/mctl-api/compare/4.135.0...4.136.0) (2026-10-27)


### Features

* **agents:** issue-843-test-mcp-router-wiring-test-for-mcpwrite ([8b03011](https://github.com/mctlhq/mctl-api/commit/8b03011d1ef37b11900f6443304b3ccd90ff6a97))

## [4.135.0](https://github.com/mctlhq/mctl-api/compare/4.134.0...4.135.0) (2026-10-27)


### Features

* **agents:** issue-814-feat-mcp-mctl-ask-support-and-mctl-get-s ([02e2548](https://github.com/mctlhq/mctl-api/commit/02e2548689c1020085aa6eb9882dc781165a1829))


### Bug Fixes

* **mcp:** let the support wait outlive the 30s request timeout ([1a48bb5](https://github.com/mctlhq/mctl-api/commit/1a48bb57e519e9bf0d374bdacaa1bf74c89d2329))

## [4.134.0](https://github.com/mctlhq/mctl-api/compare/4.133.0...4.134.0) (2026-10-27)


### Features

* **metrics:** count identity hook decisions by target, kind and reason ([b3d9f6c](https://github.com/mctlhq/mctl-api/commit/b3d9f6c65b05ce1ac6729b6edd215183f1fa64fe))

## [4.133.0](https://github.com/mctlhq/mctl-api/compare/4.132.0...4.133.0) (2026-10-27)


### Features

* **agents:** issue-836-feat-whoami-report-the-bound-tenant-of-a ([22a4fb3](https://github.com/mctlhq/mctl-api/commit/22a4fb364e7f5ac19e358c168f839b30d6e809be))
* **agents:** issue-836-feat-whoami-report-the-bound-tenant-of-a ([4dd2ece](https://github.com/mctlhq/mctl-api/commit/4dd2ecefa899cf70e59770cce57b9b07d4dea381))

## [4.132.0](https://github.com/mctlhq/mctl-api/compare/4.131.0...4.132.0) (2026-10-27)


### Features

* **usage:** accept price_source and skip catalog pricing for third-party rows ([0003e8d](https://github.com/mctlhq/mctl-api/commit/0003e8d086d104622b23bcada506ac7b7243d2f8))
* **usage:** accept price_source and skip catalog pricing for third-party rows ([1580eab](https://github.com/mctlhq/mctl-api/commit/1580eab5d3f133dde16a2ab17d1135306b6334c9)), closes [#827](https://github.com/mctlhq/mctl-api/issues/827)


### Bug Fixes

* **usage:** price provider_free rows that report their own cost ([762c12f](https://github.com/mctlhq/mctl-api/commit/762c12f1221371a09703e1f8c1ace7d3fe4d3e73))
* **usage:** refuse the provider_free marker on catalog rows ([be6a8a8](https://github.com/mctlhq/mctl-api/commit/be6a8a8b56d2b4bffd2e92d6ea3caa8d29caa362))

## [4.131.0](https://github.com/mctlhq/mctl-api/compare/4.130.0...4.131.0) (2026-10-27)


### Features

* **agents:** issue-830-feat-incidents-support-incident-producer ([214a687](https://github.com/mctlhq/mctl-api/commit/214a687580aaa4847c1c662f9aa4533252756072))
* **agents:** issue-830-feat-incidents-support-incident-producer ([b8f9649](https://github.com/mctlhq/mctl-api/commit/b8f964945f5cfa09da586ca587340627117ef5ab))


### Bug Fixes

* **incidents:** never hand the support producer another incident's row ([3498d51](https://github.com/mctlhq/mctl-api/commit/3498d51347a6e2a880f9eaf6999ee79ae14c2196))

## [4.130.0](https://github.com/mctlhq/mctl-api/compare/4.129.0...4.130.0) (2026-10-27)


### Features

* **agents:** issue-826-feat-deploy-deploy-analyze-tier-0-and-a ([51ac15b](https://github.com/mctlhq/mctl-api/commit/51ac15b8a630af192dd596d1f511585dc3eeb4b6))
* **agents:** issue-826-feat-deploy-deploy-analyze-tier-0-and-a ([ee7aaca](https://github.com/mctlhq/mctl-api/commit/ee7aacaa98b20d5dcaad24556f71d48060c4ab95))


### Bug Fixes

* **deploy:** size GitHub reads by API shape, not by our file limits ([51a063c](https://github.com/mctlhq/mctl-api/commit/51a063c2936b10985cafcce1eca6be6772edc770))

## [4.129.0](https://github.com/mctlhq/mctl-api/compare/4.128.1...4.129.0) (2026-10-27)


### Features

* **workitems:** accept an a2a execution engine ([1b3743e](https://github.com/mctlhq/mctl-api/commit/1b3743ebe8139c6af45cd8380025a22ec251d265))
* **workitems:** accept an a2a execution engine ([17ca1ad](https://github.com/mctlhq/mctl-api/commit/17ca1adfbf8df075f2188b483dba82e0163f6ba5))

## [4.128.1](https://github.com/mctlhq/mctl-api/compare/4.128.0...4.128.1) (2026-10-27)


### Bug Fixes

* **agents:** accept mctl-support in DevLoop service enums ([a2c75d7](https://github.com/mctlhq/mctl-api/commit/a2c75d7c66cce80ad89426dd8b5d4c531489de14))
* **agents:** accept mctl-support in DevLoop service enums ([cb0f1d0](https://github.com/mctlhq/mctl-api/commit/cb0f1d0f4122b8a44518e8ca50aa54c789572366))

## [4.128.0](https://github.com/mctlhq/mctl-api/compare/4.127.0...4.128.0) (2026-10-27)


### Features

* **agents:** issue-813-feat-audit-audit-reads-made-under-the-su ([8a5ddf6](https://github.com/mctlhq/mctl-api/commit/8a5ddf6137146fa17e206ab8a7306676c3d573b2))


### Bug Fixes

* **api:** audit MCP tool calls once, not per transport request ([a8b1581](https://github.com/mctlhq/mctl-api/commit/a8b1581862b7a8efc7f8ccd910181e55f63866d1))

## [4.127.0](https://github.com/mctlhq/mctl-api/compare/4.126.0...4.127.0) (2026-10-27)


### Features

* **agents:** issue-812-feat-api-tenant-scoped-pod-state-and-eve ([24e1a3e](https://github.com/mctlhq/mctl-api/commit/24e1a3e69abcb4e6620be0092901ea5606fbf97c))
* **agents:** issue-812-feat-api-tenant-scoped-pod-state-and-eve ([3b0a451](https://github.com/mctlhq/mctl-api/commit/3b0a4518cba1890c01dc0c9343276dce41f37d42))


### Bug Fixes

* **api:** match events by workload, not bare name prefix ([c29078d](https://github.com/mctlhq/mctl-api/commit/c29078dce5137384db12351fc5f800b933ba6387))
* **api:** refuse workload reads for unregistered tenants ([299238a](https://github.com/mctlhq/mctl-api/commit/299238a194a93e56efe3bd478de991cc84c7b1dc))
* **k8s:** keep sibling releases out of a workload's pods and events ([79d9f7b](https://github.com/mctlhq/mctl-api/commit/79d9f7b5fed37bca513e6cf2a921595a7fd70b1a))

## [4.126.0](https://github.com/mctlhq/mctl-api/compare/4.125.0...4.126.0) (2026-10-26)


### Features

* **agents:** issue-811-feat-auth-tenant-bound-support-agent-sco ([347b3e6](https://github.com/mctlhq/mctl-api/commit/347b3e63cfd6ebe1132c8c7a94fce6d6e5867e38))
* **agents:** issue-811-feat-auth-tenant-bound-support-agent-sco ([33237a5](https://github.com/mctlhq/mctl-api/commit/33237a592867fac62c6e11ab3eca71215285b052))


### Bug Fixes

* **auth:** bind the member-minted support token to its own tenant's execution ([694f165](https://github.com/mctlhq/mctl-api/commit/694f16532f88018d8e23087428db8713daa4a233))
* **auth:** check tenant membership before tenant existence on mint ([55006fa](https://github.com/mctlhq/mctl-api/commit/55006fae20e233029c2799814775baf891465041))

## [4.125.0](https://github.com/mctlhq/mctl-api/compare/4.124.0...4.125.0) (2026-10-26)


### Features

* **agents:** issue-801-ci-security-upload-trivy-sarif-to-github ([621ffd2](https://github.com/mctlhq/mctl-api/commit/621ffd22e6b4cfb94e6a8175770df03d30203a41))
* **agents:** issue-801-ci-security-upload-trivy-sarif-to-github ([d3f64b2](https://github.com/mctlhq/mctl-api/commit/d3f64b25f9b6886d3a6b03db83527b77df6e2dac))
* **agents:** issue-802-feat-security-github-code-scanning-alert ([0e3b410](https://github.com/mctlhq/mctl-api/commit/0e3b4107bf3c8da5bc1c4d51159344d7ed190656))
* **agents:** issue-802-feat-security-github-code-scanning-alert ([4ba9d40](https://github.com/mctlhq/mctl-api/commit/4ba9d408db9cba2cef90cb4aafb0cfc88f127274))
* **agents:** issue-805-feat-auth-asymmetric-jwt-signing-jwks-an ([e8c232e](https://github.com/mctlhq/mctl-api/commit/e8c232edcaa14ab7a2aee58e7e0768002611d9da))
* **agents:** issue-805-feat-auth-asymmetric-jwt-signing-jwks-an ([86c10ed](https://github.com/mctlhq/mctl-api/commit/86c10edbfdf927656b7dc828b7db0efc15eebc70))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-802-feat-security-github-code-scanning-alert ([75c7a7a](https://github.com/mctlhq/mctl-api/commit/75c7a7a0233015f37c9aeaf7607528c905514534))
* **agents:** address P1/P2 codex findings on issue-805-feat-auth-asymmetric-jwt-signing-jwks-an ([9399617](https://github.com/mctlhq/mctl-api/commit/93996176845f96cb7784e47dc8698ec964844465))
* **ci:** fix failing required checks on issue-802-feat-security-github-code-scanning-alert ([2d58b43](https://github.com/mctlhq/mctl-api/commit/2d58b4380a5e99662ce4938f99b074ae42a038bd))

## [4.124.0](https://github.com/mctlhq/mctl-api/compare/4.123.1...4.124.0) (2026-10-26)


### Features

* **agents:** issue-774-feat-api-securityfinding-v1-store-and-ap ([8023be0](https://github.com/mctlhq/mctl-api/commit/8023be01825a1009380cdd4d35bf4377f63b491e))
* **agents:** issue-774-feat-api-securityfinding-v1-store-and-ap ([2ee37c6](https://github.com/mctlhq/mctl-api/commit/2ee37c653ca48ee5ebb684ff8e62fca51e018c92))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-774-feat-api-securityfinding-v1-store-and-ap ([eec0a88](https://github.com/mctlhq/mctl-api/commit/eec0a883205b84789c861e591d9cd533b0a0ecd9))
* **agents:** address P1/P2 codex findings on issue-774-feat-api-securityfinding-v1-store-and-ap ([62bd2f5](https://github.com/mctlhq/mctl-api/commit/62bd2f58c2ec59e74f1f5331ebe48afea9d14a65))

## [4.123.1](https://github.com/mctlhq/mctl-api/compare/4.123.0...4.123.1) (2026-10-25)


### Bug Fixes

* **api:** log the token repository on a build-binding refusal ([4460077](https://github.com/mctlhq/mctl-api/commit/4460077de74bc875cec473dbe18cfbe9e2703a49))
* **api:** log the token repository on a build-binding refusal ([824d899](https://github.com/mctlhq/mctl-api/commit/824d899e2b355e3ebe2fb4178aa890829aa20b41))

## [4.123.0](https://github.com/mctlhq/mctl-api/compare/4.122.1...4.123.0) (2026-10-25)


### Features

* **ci:** let build-image.yaml check a repo's App binding via OIDC ([1f1ad3c](https://github.com/mctlhq/mctl-api/commit/1f1ad3cba3e44a9739d0c282ec4dffe72fcebdc1))
* **ci:** let build-image.yaml check a repo's App binding via OIDC ([a05c392](https://github.com/mctlhq/mctl-api/commit/a05c3921c974ae67a04a429b4e548d789274ca06))


### Bug Fixes

* **ci:** also pin the build-binding caller's repository to mctl-gitops ([ad0d369](https://github.com/mctlhq/mctl-api/commit/ad0d36945ab6e6333c96f771f55a19668075d4d2))

## [4.122.1](https://github.com/mctlhq/mctl-api/compare/4.122.0...4.122.1) (2026-10-25)


### Bug Fixes

* **repos:** act as a principal's linked GitHub login on repo routes ([c339db7](https://github.com/mctlhq/mctl-api/commit/c339db7dabc9a68c85191d402798fa40c668783c))
* **repos:** act as a principal's linked GitHub login on repo routes ([1ac7556](https://github.com/mctlhq/mctl-api/commit/1ac755610bbb8f600eb2c2c23bf2ca99161f37ff))

## [4.122.0](https://github.com/mctlhq/mctl-api/compare/4.121.0...4.122.0) (2026-10-25)


### Features

* **agents:** issue-584-mctl-list-repos-always-fails-backstage-r ([f3b0cad](https://github.com/mctlhq/mctl-api/commit/f3b0cadb94297c00831a254350fc5501b3150a6d))


### Bug Fixes

* **agents:** issue-584-mctl-list-repos-always-fails-backstage-r ([c1174b5](https://github.com/mctlhq/mctl-api/commit/c1174b5d19092f5422d38e87e69fa964fd3598ea))
* **repos:** refuse truncated or oversized github-app-connect bodies ([7d0b03f](https://github.com/mctlhq/mctl-api/commit/7d0b03f9bc64e0ea45cd20e95e8b709e61c1d6d5))

## [4.121.0](https://github.com/mctlhq/mctl-api/compare/4.120.2...4.121.0) (2026-10-25)


### Features

* **tenants:** default create-tenant internet egress to open ([5348231](https://github.com/mctlhq/mctl-api/commit/5348231a7a7cede951d2ee920e931a5628eb1755))
* **tenants:** default create-tenant internet egress to open ([8a1d25c](https://github.com/mctlhq/mctl-api/commit/8a1d25c66b17005891718f6dfcea8adb82f9d885))

## [4.120.2](https://github.com/mctlhq/mctl-api/compare/4.120.1...4.120.2) (2026-10-25)


### Bug Fixes

* **auth:** refuse a refresh before rotating, not after ([2ba86ca](https://github.com/mctlhq/mctl-api/commit/2ba86ca6681c0eb533c1c8756649b624ecc79134))
* **auth:** refuse a refresh before rotating, not after ([5a71b51](https://github.com/mctlhq/mctl-api/commit/5a71b510a3bc7b670d4c59616dfbcfe8e0e3ede5))

## [4.120.1](https://github.com/mctlhq/mctl-api/compare/4.120.0...4.120.1) (2026-10-24)


### Bug Fixes

* **previews:** keep the Kubernetes error out of the 503 body ([21c2233](https://github.com/mctlhq/mctl-api/commit/21c2233a43c63d961e8f860ec361d6cb057b8c71))
* **previews:** keep the Kubernetes error out of the 503 body ([ba82d04](https://github.com/mctlhq/mctl-api/commit/ba82d04d00e0a3fa437b5d1e87c910b28785da73)), closes [#698](https://github.com/mctlhq/mctl-api/issues/698)

## [4.120.0](https://github.com/mctlhq/mctl-api/compare/4.119.0...4.120.0) (2026-10-24)


### Features

* **agents:** issue-698-mctl-list-previews-reports-count-0-when ([4bf9ecf](https://github.com/mctlhq/mctl-api/commit/4bf9ecf668231a40797cb856a0bb730bb21ab184))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-698-mctl-list-previews-reports-count-0-when ([728551f](https://github.com/mctlhq/mctl-api/commit/728551f7e1d3e3e51c334f631eeeac6cfa873f55))
* **agents:** issue-698-mctl-list-previews-reports-count-0-when ([18c9ac3](https://github.com/mctlhq/mctl-api/commit/18c9ac313c1a1ed81e19756d6699627f257b9cd1))

## [4.119.0](https://github.com/mctlhq/mctl-api/compare/4.118.1...4.119.0) (2026-10-23)


### Features

* **auth:** let an investigate run token seal its own snapshot ([f45d338](https://github.com/mctlhq/mctl-api/commit/f45d3387432fae271877f92884ae9ae838692336))
* **auth:** let an investigate run token seal its own snapshot ([df2ed29](https://github.com/mctlhq/mctl-api/commit/df2ed29646c47ae112d3f4dac1e4511db0ec0782))


### Bug Fixes

* **api:** seal check asks the run's scope for the route itself ([38edf6a](https://github.com/mctlhq/mctl-api/commit/38edf6a89d6501f6fc43a12768edb9353f48bb46))

## [4.118.1](https://github.com/mctlhq/mctl-api/compare/4.118.0...4.118.1) (2026-10-23)


### Bug Fixes

* **mcp:** spend a receipt whose call was cancelled mid-handler ([8ea480e](https://github.com/mctlhq/mctl-api/commit/8ea480e28686c5526336f8238dc80b12f7d891b1)), closes [#772](https://github.com/mctlhq/mctl-api/issues/772)
* **mcp:** spend agent receipts after the handler, bound their age ([0c7e163](https://github.com/mctlhq/mctl-api/commit/0c7e16362991221c5afc5fc8b3fc6447b925a79c))
* **mcp:** spend agent receipts after the handler, bound their age ([2cd6f9b](https://github.com/mctlhq/mctl-api/commit/2cd6f9bef81f2d9469a0bda077e30819b4451565))

## [4.118.0](https://github.com/mctlhq/mctl-api/compare/4.117.0...4.118.0) (2026-10-23)


### Features

* **agents:** issue-764-fix-dev-loop-temporal-client-that-fails ([f9e4663](https://github.com/mctlhq/mctl-api/commit/f9e4663cdf4a831a89fcc5caf438677105f788a6))


### Bug Fixes

* **agents:** issue-764-fix-dev-loop-temporal-client-that-fails ([f20d498](https://github.com/mctlhq/mctl-api/commit/f20d498607c5baba372d468763b41400d4afeeee))
* **ci:** fix failing required checks on issue-764-fix-dev-loop-temporal-client-that-fails ([399ada9](https://github.com/mctlhq/mctl-api/commit/399ada9fdbac73445834450afead8c3311ea8696))

## [4.117.0](https://github.com/mctlhq/mctl-api/compare/4.116.1...4.117.0) (2026-10-23)


### Features

* **agents:** issue-721-governance-harden-action-approval-contra ([329f17c](https://github.com/mctlhq/mctl-api/commit/329f17c6c238494947bfe3bcb59a9b5702760a93))
* **agents:** issue-721-governance-harden-action-approval-contra ([cde6eb0](https://github.com/mctlhq/mctl-api/commit/cde6eb0527e4666501e164543d5b38212c459cec))
* **auth:** exchange run tokens for investigate runs without an execution ([1688c3e](https://github.com/mctlhq/mctl-api/commit/1688c3edbfeaea2b5da86aa40b8369918d5ef203))
* **auth:** exchange run tokens for investigate runs without an execution ([ea3c09f](https://github.com/mctlhq/mctl-api/commit/ea3c09f73f6d35e21da5ba7e1249f658ae5b52da))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-721-governance-harden-action-approval-contra ([22b5c00](https://github.com/mctlhq/mctl-api/commit/22b5c004f3477f2379ead0c44b62111eff84c2ca))

## [4.116.1](https://github.com/mctlhq/mctl-api/compare/4.116.0...4.116.1) (2026-10-22)


### Bug Fixes

* **operations:** reserve the tracing namespace as a tenant name ([8430d88](https://github.com/mctlhq/mctl-api/commit/8430d88da46118c6ae03cbccb4fb4a14aa01b113))
* **operations:** reserve the tracing namespace as a tenant name ([5bc0355](https://github.com/mctlhq/mctl-api/commit/5bc0355659dcbdb3daf90d1728e8c0385166ef33))

## [4.116.0](https://github.com/mctlhq/mctl-api/compare/4.115.1...4.116.0) (2026-10-22)


### Features

* **auth:** exchange an agent pod's ServiceAccount token for a run token ([1c52a5d](https://github.com/mctlhq/mctl-api/commit/1c52a5d89466cbe392e767454e97d99b1bd698c7))
* **auth:** server-defined scopes for agent run tokens ([643a67f](https://github.com/mctlhq/mctl-api/commit/643a67fbd6a929d0f735427b62115f19667458f7))


### Bug Fixes

* **api:** bound and quiet the unauthenticated run token exchange ([0a2d0d1](https://github.com/mctlhq/mctl-api/commit/0a2d0d1722b95d7077b0c800cc42e71686091d18))

## [4.115.1](https://github.com/mctlhq/mctl-api/compare/4.115.0...4.115.1) (2026-10-21)


### Bug Fixes

* **agents:** accept mctl-claude-remote and mctl-alice in DevLoop enums ([5cd3a5d](https://github.com/mctlhq/mctl-api/commit/5cd3a5d122cc59a81317195d9f458ee00db0231f))
* **agents:** accept mctl-claude-remote and mctl-alice in DevLoop enums ([be9f608](https://github.com/mctlhq/mctl-api/commit/be9f608af1ea3087baefb0027bb64231dae93356))

## [4.115.0](https://github.com/mctlhq/mctl-api/compare/4.114.0...4.115.0) (2026-10-21)


### Features

* **agents:** issue-748-feat-mcp-read-only-agent-asset-index-and ([73a5ef1](https://github.com/mctlhq/mctl-api/commit/73a5ef13ade5a56d49509e4adade8a002d3d50af))
* **agents:** issue-748-feat-mcp-read-only-agent-asset-index-and ([ba48fc4](https://github.com/mctlhq/mctl-api/commit/ba48fc408a624b81ce72c87c5eae5533645c3a69))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-748-feat-mcp-read-only-agent-asset-index-and ([72086aa](https://github.com/mctlhq/mctl-api/commit/72086aa5963ade3fafa228a1723b42092741cb9d))
* **agents:** address P1/P2 codex findings on issue-748-feat-mcp-read-only-agent-asset-index-and ([9e1eaa1](https://github.com/mctlhq/mctl-api/commit/9e1eaa1362dd867ae071e968f1fa0d9ddd75c8c6))

## [4.114.0](https://github.com/mctlhq/mctl-api/compare/4.113.1...4.114.0) (2026-10-21)


### Features

* **incidents:** audit successful changes and record the resolver ([7cf6d9e](https://github.com/mctlhq/mctl-api/commit/7cf6d9e6441d07976710343848e9878854f80873))
* **incidents:** audit successful changes and record the resolver ([5d58dc8](https://github.com/mctlhq/mctl-api/commit/5d58dc8762933a0276ad95a9291b8dbdafaa74ed))


### Bug Fixes

* **incidents:** keep the first resolver on a repeat resolve ([72abb8a](https://github.com/mctlhq/mctl-api/commit/72abb8aadf96b3f1a5e7f9ea3a084f61b65857c6))

## [4.113.1](https://github.com/mctlhq/mctl-api/compare/4.113.0...4.113.1) (2026-10-21)


### Bug Fixes

* **api:** bound the receipt gate counter's mode label ([c8a5830](https://github.com/mctlhq/mctl-api/commit/c8a58309635f8d261c4bd7743515b885804b3048))
* **deps:** build with Go 1.26.10 ([cd2b7e9](https://github.com/mctlhq/mctl-api/commit/cd2b7e91d9f754a1b53fe9d949876bcbeb7c0b56))
* **deps:** build with Go 1.26.10 ([7290424](https://github.com/mctlhq/mctl-api/commit/7290424be789b9ee1ab7a97be7999770ece7421e))

## [4.113.0](https://github.com/mctlhq/mctl-api/compare/4.112.0...4.113.0) (2026-10-20)


### Features

* **decisions:** persist durable decision and execution-attempt records ([c5419da](https://github.com/mctlhq/mctl-api/commit/c5419da3267101e0c4fcbfefc2c7036b4ba51bd5))
* **decisions:** persist durable decision and execution-attempt records ([63a700c](https://github.com/mctlhq/mctl-api/commit/63a700cc33aea27cad526e4edaeaed688722790a))


### Bug Fixes

* **decisions:** bind only permitting decisions to their approval ([5779461](https://github.com/mctlhq/mctl-api/commit/57794612d1e0dbc554518dae8c06e2aab642e777))
* **decisions:** normalize timestamps to microseconds before storing ([6d344b9](https://github.com/mctlhq/mctl-api/commit/6d344b9402bc575ae0c374d256d7ba3cf3a08a05))
* **decisions:** own rate bucket, read-time binding check for refusals ([dcdda50](https://github.com/mctlhq/mctl-api/commit/dcdda50b2acc902dc292f9a20fa366ce7c4f11ae))

## [4.112.0](https://github.com/mctlhq/mctl-api/compare/4.111.0...4.112.0) (2026-10-20)


### Features

* **mcp:** count receipt gate decisions and describe malformed refs ([6be853e](https://github.com/mctlhq/mctl-api/commit/6be853e8ef93be89ff885e5446a2e67cd44cdcf9))
* **mcp:** count receipt gate decisions and describe malformed refs ([1a466f0](https://github.com/mctlhq/mctl-api/commit/1a466f01dd396f8773316b8c981113310b29d0da))

## [4.111.0](https://github.com/mctlhq/mctl-api/compare/4.110.0...4.111.0) (2026-10-20)


### Features

* **mcp:** receipt gate for governed agent tool calls ([0847e26](https://github.com/mctlhq/mctl-api/commit/0847e26a6419aa5867e3ed17253c2af46658bee4))
* **mcp:** receipt gate for governed agent tool calls ([9dbca7d](https://github.com/mctlhq/mctl-api/commit/9dbca7d052dfe46fe3877a16abae0da5f39d269d))


### Bug Fixes

* **mcp:** bound receipt shape and refuse enforce without store ([47778de](https://github.com/mctlhq/mctl-api/commit/47778de3caa7903a14645dc19933090a09da309e))
* **mcp:** state the receipt id character check positively ([22b39a2](https://github.com/mctlhq/mctl-api/commit/22b39a2f7c9f54bf63fdf73141cc2a93a99289c3))

## [4.110.0](https://github.com/mctlhq/mctl-api/compare/4.109.1...4.110.0) (2026-10-20)


### Features

* **pgshared:** export shared pool stats and log pool sizes ([f7da38a](https://github.com/mctlhq/mctl-api/commit/f7da38ad69e5949d29682d74b1add89b6002f398))
* **pgshared:** export shared pool stats and log pool sizes ([c7a9a93](https://github.com/mctlhq/mctl-api/commit/c7a9a93cdfe3300093070aedbeb248f8e6fd63a2)), closes [#731](https://github.com/mctlhq/mctl-api/issues/731)

## [4.109.1](https://github.com/mctlhq/mctl-api/compare/4.109.0...4.109.1) (2026-10-19)


### Bug Fixes

* **db:** share one bounded pgxpool per database URL ([6236105](https://github.com/mctlhq/mctl-api/commit/6236105d14148fa94d6630a04c0b8736a45ae7fa))

## [4.109.0](https://github.com/mctlhq/mctl-api/compare/4.108.1...4.109.0) (2026-10-19)


### Features

* **approve:** require the reviewed content digest on direct approve ([5dc3ca8](https://github.com/mctlhq/mctl-api/commit/5dc3ca8d15ab3fcd7e266cbdf10327f3a527c609))
* **approve:** require the reviewed content digest on direct approve ([6aeed3b](https://github.com/mctlhq/mctl-api/commit/6aeed3bb884d45b489c0a56585a79f1497f44160))


### Bug Fixes

* **approve:** count a digest-refused relay as refused ([2ac818a](https://github.com/mctlhq/mctl-api/commit/2ac818a83158d29eff2e4e8c5461ee315e7b6dd2))

## [4.108.1](https://github.com/mctlhq/mctl-api/compare/4.108.0...4.108.1) (2026-10-19)


### Bug Fixes

* **signup:** reserve CPU for starter deployment workflows ([7256e03](https://github.com/mctlhq/mctl-api/commit/7256e034fa971c428b4938d5e3d3ee2c2c49748b))
* **signup:** reserve CPU for starter deployment workflows ([0244bac](https://github.com/mctlhq/mctl-api/commit/0244bac0ccbfa233d38b287be91ae0e9b2f43ca7))

## [4.108.0](https://github.com/mctlhq/mctl-api/compare/4.107.0...4.108.0) (2026-10-19)


### Features

* **signup:** fund only the bounded starter profile ([5f4171f](https://github.com/mctlhq/mctl-api/commit/5f4171f8d0bf53d80f2518b807f25713c475516b))
* **signup:** fund only the bounded starter profile ([8081830](https://github.com/mctlhq/mctl-api/commit/80818306463263baaa1f2516b39e99178fae0ab4))

## [4.107.0](https://github.com/mctlhq/mctl-api/compare/4.106.0...4.107.0) (2026-10-19)


### Features

* **agents:** issue-700-governance-define-authority-and-decision ([6720be5](https://github.com/mctlhq/mctl-api/commit/6720be58888348b3858b8830ebaf60a52f83a68c))


### Bug Fixes

* **approval:** audit decide pre-read refusals; complete test fixtures ([f7b249c](https://github.com/mctlhq/mctl-api/commit/f7b249c9850ff1f86bacd6c7aa9bb5592cd22707))
* **approval:** state refusal before revalidation; refuse incomplete create ([5ad100d](https://github.com/mctlhq/mctl-api/commit/5ad100dcc72a474a60e9d37753eff56d0be3a49b))

## [4.106.0](https://github.com/mctlhq/mctl-api/compare/4.105.1...4.106.0) (2026-10-19)


### Features

* administer invitations with funded workspace reservations ([84fd753](https://github.com/mctlhq/mctl-api/commit/84fd75396ae3ae7353ca5bca3a69a3a8c21fe403))
* administer invitations with funded workspace reservations ([b5394f6](https://github.com/mctlhq/mctl-api/commit/b5394f69a2016374a33adbd7d5d3690d70117278))
* **approval:** approval provenance and single-use execution mark ([f70d888](https://github.com/mctlhq/mctl-api/commit/f70d88884e16298e33f90a79585b4d67b426571e))
* **approval:** approval provenance and single-use execution mark ([b9af9bf](https://github.com/mctlhq/mctl-api/commit/b9af9bf5e04e6080b74241ab4e499f735b4c645c))


### Bug Fixes

* **approval:** omit an empty approval_ref and accept any artifact hash ([a669cda](https://github.com/mctlhq/mctl-api/commit/a669cdad703127e39eeb7775812bf92dd1529ba8))
* bind signup claim to authenticated surface actor ([f2771a4](https://github.com/mctlhq/mctl-api/commit/f2771a4fc7afe038804c6aebff348197cbd35667))
* isolate queue failures and verify admission entry points ([6dafe00](https://github.com/mctlhq/mctl-api/commit/6dafe00a2f987b85fb36e4402235296d8dad0ce1))
* preserve existing signup paths within admission budgets ([c704e93](https://github.com/mctlhq/mctl-api/commit/c704e93a99d73be8ff9e6a8b32af64225127a4c2))
* reserve capacity after validation under private signup policy ([5a6c5b2](https://github.com/mctlhq/mctl-api/commit/5a6c5b249af14a62e4f3b0a27063af099e1a4c3e))
* **signup:** guard claimed names and expose safe diagnostics ([9db22db](https://github.com/mctlhq/mctl-api/commit/9db22dbb9fb94779ef1b34ccdbc8e517bf084d9d))
* **signup:** inspect all existing workspace memberships ([e367320](https://github.com/mctlhq/mctl-api/commit/e367320c26049d1c4363a614df747bf2caf3d4a1))

## [4.105.1](https://github.com/mctlhq/mctl-api/compare/4.105.0...4.105.1) (2026-10-18)


### Bug Fixes

* **incidents:** pin that refused incident lookups change nothing ([ef42f5f](https://github.com/mctlhq/mctl-api/commit/ef42f5faaaf9a8d4940129b24fe1a73135e82870))
* **incidents:** pin that refused incident lookups change nothing ([d67ca18](https://github.com/mctlhq/mctl-api/commit/d67ca18e0b32cd13ae72180410bc62cf8cc075fa)), closes [#707](https://github.com/mctlhq/mctl-api/issues/707)

## [4.105.0](https://github.com/mctlhq/mctl-api/compare/4.104.0...4.105.0) (2026-10-18)


### Features

* **agents:** issue-707-fix-incidents-make-incident-prefix-looku ([b87c1aa](https://github.com/mctlhq/mctl-api/commit/b87c1aac083fe5be9c7d04b79121390a39851b6d))
* **oauth:** optional ZITADEL redirect base for local e2e runs ([8aa7bdf](https://github.com/mctlhq/mctl-api/commit/8aa7bdf0f45f2686befd4f9a40912ee4ad9b6773))
* **oauth:** optional ZITADEL redirect base for local e2e runs ([dadbe2a](https://github.com/mctlhq/mctl-api/commit/dadbe2a5775d735aefb176838ff71ec1863e41f5))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-707-fix-incidents-make-incident-prefix-looku ([eac099f](https://github.com/mctlhq/mctl-api/commit/eac099f329479bcf4305329c84e98b50b909f708))
* **agents:** issue-707-fix-incidents-make-incident-prefix-looku ([824b008](https://github.com/mctlhq/mctl-api/commit/824b0082fec52c8f7aeac0c18f0a091885914123))
* **cimd:** remember a document fetch failure for minTTL only ([9fd762f](https://github.com/mctlhq/mctl-api/commit/9fd762f28668153b3f3b5f8603fcefb3bd1a60b7))
* **cimd:** remember a document fetch failure for minTTL only ([a9c6c01](https://github.com/mctlhq/mctl-api/commit/a9c6c01fb0ecaaa0d0d00255243d6c813929e4d1)), closes [#702](https://github.com/mctlhq/mctl-api/issues/702)
* **oauth:** allow the consent redirect in the page's form-action ([dd377f2](https://github.com/mctlhq/mctl-api/commit/dd377f27b46c3074af70654744d5cf2c395e472b))
* **oauth:** allow the consent redirect in the page's form-action ([9e1a45e](https://github.com/mctlhq/mctl-api/commit/9e1a45e3d7f2b9af82c44d83841f76ce63049420))

## [4.104.0](https://github.com/mctlhq/mctl-api/compare/4.103.0...4.104.0) (2026-10-18)


### Features

* **auth:** accept private_key_jwt for CIMD clients ([7f8706a](https://github.com/mctlhq/mctl-api/commit/7f8706a6f35ae2bf1aeee858e63cc36166bb8cef))
* **auth:** accept private_key_jwt for CIMD clients ([b19fea4](https://github.com/mctlhq/mctl-api/commit/b19fea4ecd7cb8370b158c36f77bddbf0cf147ae)), closes [#694](https://github.com/mctlhq/mctl-api/issues/694)


### Bug Fixes

* **auth:** address [#699](https://github.com/mctlhq/mctl-api/issues/699) review on private_key_jwt ([6fac513](https://github.com/mctlhq/mctl-api/commit/6fac513c0ea683a0659f429fe1db281ea6911bb0))
* **cimd:** answer an unknown kid with the refetch error during the floor ([586e3da](https://github.com/mctlhq/mctl-api/commit/586e3da08256b5ed0590caafadc575e01498b65d))
* **cimd:** keep known keys when a key set refetch fails ([aed4bfe](https://github.com/mctlhq/mctl-api/commit/aed4bfe450868490bf40418ce78aa59633b857e6))

## [4.103.0](https://github.com/mctlhq/mctl-api/compare/4.102.0...4.103.0) (2026-10-18)


### Features

* **oauth:** split CIMD into OAUTH_CIMD_ACCEPT and OAUTH_CIMD_ADVERTISE ([2535724](https://github.com/mctlhq/mctl-api/commit/25357249e947974b15878d681ca3b0746919a4ed))
* **oauth:** split CIMD into OAUTH_CIMD_ACCEPT and OAUTH_CIMD_ADVERTISE ([216d4d5](https://github.com/mctlhq/mctl-api/commit/216d4d599078fffb7b0d51ebe9dd898b799afbf5)), closes [#693](https://github.com/mctlhq/mctl-api/issues/693)


### Bug Fixes

* **cimd:** drop unusable redirect entries instead of the document ([5dd4e73](https://github.com/mctlhq/mctl-api/commit/5dd4e73d5001271b7ee3adee711b74596ad612a6))
* **cimd:** drop unusable redirect entries instead of the document ([03eefce](https://github.com/mctlhq/mctl-api/commit/03eefceb2881c90be2a7b6b037dcc58a442466c2)), closes [#693](https://github.com/mctlhq/mctl-api/issues/693)
* **cimd:** log dropped redirect entries on a refused redirect ([b88d520](https://github.com/mctlhq/mctl-api/commit/b88d5209c061a6a420fd4d3472c7ccead3c42ecd))
* **oauth:** clip the logged redirect_uri; clip the cached slice ([0202331](https://github.com/mctlhq/mctl-api/commit/02023310ec5d98fb879f59c53fd16f93b856e5ae))

## [4.102.0](https://github.com/mctlhq/mctl-api/compare/4.101.1...4.102.0) (2026-10-18)


### Features

* orchestrate explicit full customer account deletion ([c8deb0a](https://github.com/mctlhq/mctl-api/commit/c8deb0a1eb0d7802d9aacf724d98065a91ad15da))

## [4.101.1](https://github.com/mctlhq/mctl-api/compare/4.101.0...4.101.1) (2026-10-18)


### Bug Fixes

* **netsafe:** refuse 2001::/23 and 3fff::/20; document CIMD limits ([148ec5b](https://github.com/mctlhq/mctl-api/commit/148ec5b68f6dbe52aef1b6c96166254ba9ade19f))
* **netsafe:** refuse 2001::/23 and 3fff::/20; document CIMD limits ([e4a01fa](https://github.com/mctlhq/mctl-api/commit/e4a01faa6e1396e3aef7ec8b798a32e47552f5db)), closes [#687](https://github.com/mctlhq/mctl-api/issues/687)

## [4.101.0](https://github.com/mctlhq/mctl-api/compare/4.100.1...4.101.0) (2026-10-18)


### Miscellaneous Chores

* release 4.101.0 ([e47d240](https://github.com/mctlhq/mctl-api/commit/e47d240f5fa9e89f8e8a115b21197b6bd5bade37))

## [4.100.1](https://github.com/mctlhq/mctl-api/compare/4.100.0...4.100.1) (2026-10-18)


### Bug Fixes

* **cimd:** 30s cache floor, ignore an invalid max-age ([1c6be55](https://github.com/mctlhq/mctl-api/commit/1c6be5507031ff4c7a80179d777b7063b08396c8)), closes [#684](https://github.com/mctlhq/mctl-api/issues/684)
* **cimd:** allowlist redirect schemes, honour no-store, bound state ([0cf59fb](https://github.com/mctlhq/mctl-api/commit/0cf59fbfce4adf6999fe73445d5e6501443996dc)), closes [#684](https://github.com/mctlhq/mctl-api/issues/684)
* **cimd:** hardening P3s from the [#624](https://github.com/mctlhq/mctl-api/issues/624) review ([2ee48ef](https://github.com/mctlhq/mctl-api/commit/2ee48ef08f5021f1abc34a47cf7924171415f9b4))
* **netsafe:** refuse 6to4, Teredo, IPv4-compatible and site-local ([df4c1a2](https://github.com/mctlhq/mctl-api/commit/df4c1a29ade07fc921a15ee4961d0ba1f88cc4b2)), closes [#684](https://github.com/mctlhq/mctl-api/issues/684)
* **oauth:** per-flow consent cookie, checked before the token is spent ([c336bbb](https://github.com/mctlhq/mctl-api/commit/c336bbbd1c2e2b6bc7b957837a02462899ff218d)), closes [#684](https://github.com/mctlhq/mctl-api/issues/684)

## [4.100.0](https://github.com/mctlhq/mctl-api/compare/4.99.1...4.100.0) (2026-10-18)


### Features

* **agents:** issue-375-feat-unified-identity-add-cimd-while-kee ([abc14bb](https://github.com/mctlhq/mctl-api/commit/abc14bbda1cfaf41b484276596afb41af18fe648))

## [4.99.1](https://github.com/mctlhq/mctl-api/compare/4.99.0...4.99.1) (2026-10-18)


### Bug Fixes

* **surface-identity:** serve a known own holder when the set is incomplete ([0a0e503](https://github.com/mctlhq/mctl-api/commit/0a0e5038784c20c08ac58cbdfdfcb8aeba128936))

## [4.99.0](https://github.com/mctlhq/mctl-api/compare/4.98.0...4.99.0) (2026-10-17)


### Features

* **agents:** issue-651-feat-finops-expose-model-usage-devloop-c ([929d1d9](https://github.com/mctlhq/mctl-api/commit/929d1d96c2821a1aa0ae7bf289772654492d390d))
* **agents:** issue-651-feat-finops-expose-model-usage-devloop-c ([f1b0d4a](https://github.com/mctlhq/mctl-api/commit/f1b0d4abe280a6e4936a8cf51016d4c38c0f5287))

## [4.98.0](https://github.com/mctlhq/mctl-api/compare/4.97.0...4.98.0) (2026-10-17)


### Features

* **agents:** issue-489-authz-decide-tenant-roles-for-work-items ([2e226e1](https://github.com/mctlhq/mctl-api/commit/2e226e133bcd4c747cd4f9d52bfe4921f1725279))

## [4.97.0](https://github.com/mctlhq/mctl-api/compare/4.96.1...4.97.0) (2026-10-17)


### Features

* **approval:** pass the grant's content digest to the approve workflow ([a9cf6b1](https://github.com/mctlhq/mctl-api/commit/a9cf6b16c789a276dbe7bda008a6c2d2cf7d430c))

## [4.96.1](https://github.com/mctlhq/mctl-api/compare/4.96.0...4.96.1) (2026-10-17)


### Bug Fixes

* **surface-identity:** close the P3 follow-ups on prn_ links ([402a4de](https://github.com/mctlhq/mctl-api/commit/402a4dee6f6330a9d2df824218e772b00d588d32))
* **surface-identity:** keep revoke and admin reads off unknown holders ([8efdfd5](https://github.com/mctlhq/mctl-api/commit/8efdfd517313a88c95718c56674d1d65125be306)), closes [#663](https://github.com/mctlhq/mctl-api/issues/663)

## [4.96.0](https://github.com/mctlhq/mctl-api/compare/4.95.0...4.96.0) (2026-10-17)


### Features

* **operations:** declare the investigate owner principal param ([9b33b41](https://github.com/mctlhq/mctl-api/commit/9b33b4128fec8c4b54a1e8cf704bd41098b34632))
* **operations:** declare the investigate owner principal param ([a1a25f2](https://github.com/mctlhq/mctl-api/commit/a1a25f20b297e8a127ea83a49bfa16d65d37f4bb))

## [4.95.0](https://github.com/mctlhq/mctl-api/compare/4.94.1...4.95.0) (2026-10-17)


### Features

* **surface-identity:** let ZITADEL-only humans create surface links ([9300d53](https://github.com/mctlhq/mctl-api/commit/9300d534312322d83aacb552dfd22953475cdfa2))
* **surface-identity:** let ZITADEL-only humans create surface links ([66e8398](https://github.com/mctlhq/mctl-api/commit/66e8398424ecd92945467237de700a562ad8e74e)), closes [#646](https://github.com/mctlhq/mctl-api/issues/646)
* **work-items:** return the owner's principal id on reads ([25556e6](https://github.com/mctlhq/mctl-api/commit/25556e600c837cf1ccb7f0b27e63cb4ea1756289))
* **work-items:** return the owner's principal id on reads ([b44feb3](https://github.com/mctlhq/mctl-api/commit/b44feb3fb70cc48a7af5246f8ad6affc1ddc3800))


### Bug Fixes

* **surface-identity:** accept non-ASCII names on principal links ([9eeb373](https://github.com/mctlhq/mctl-api/commit/9eeb37314246a49f12660eca6de4470c4aa685b2))
* **surface-identity:** keep prn_ links usable and reachable ([ae92318](https://github.com/mctlhq/mctl-api/commit/ae923185c9d00aecf7ff2a95902361402a3fa1c2))

## [4.94.1](https://github.com/mctlhq/mctl-api/compare/4.94.0...4.94.1) (2026-10-17)


### Bug Fixes

* **deps:** bump google.golang.org/grpc to 1.83.2 ([4e33ba0](https://github.com/mctlhq/mctl-api/commit/4e33ba062b8a5d9d5e4efa549a3a598c93418b49))
* **deps:** bump google.golang.org/grpc to 1.83.2 ([1eeccb8](https://github.com/mctlhq/mctl-api/commit/1eeccb84078edd576d7de3024dad95c218ed7326))
* **principals:** keep the last admin in MergePrincipals ([79d4feb](https://github.com/mctlhq/mctl-api/commit/79d4febd21c5b4d2baf83405288821a6085a0839))
* **principals:** keep the last admin in MergePrincipals ([0676e43](https://github.com/mctlhq/mctl-api/commit/0676e438d49f4065aa1d3f94b0ab0ef3834680cd))

## [4.94.0](https://github.com/mctlhq/mctl-api/compare/4.93.0...4.94.0) (2026-10-17)


### Features

* **oauth:** draw the sign-in and link pages in one MCTL shell ([d1832ee](https://github.com/mctlhq/mctl-api/commit/d1832ee7c3f3be79dd9ecf973a344f3ea4ad8c25))
* **oauth:** draw the sign-in and link pages in one MCTL shell ([4ddb27a](https://github.com/mctlhq/mctl-api/commit/4ddb27ab4201360bc69a573e8252659b833dd373))

## [4.93.0](https://github.com/mctlhq/mctl-api/compare/4.92.0...4.93.0) (2026-10-17)


### Features

* **dev-loop:** restart a DevLoop whose last run was abandoned ([3360fe3](https://github.com/mctlhq/mctl-api/commit/3360fe354472f2624a2877b7ecd9f3298f8f64fb))

## [4.92.0](https://github.com/mctlhq/mctl-api/compare/4.91.0...4.92.0) (2026-10-17)


### Features

* **api:** admin endpoint to disable a human principal ([a977684](https://github.com/mctlhq/mctl-api/commit/a977684bc918436f0ed8faadf66f9959ca46d7b1))
* **api:** admin endpoint to disable a human principal ([cadec85](https://github.com/mctlhq/mctl-api/commit/cadec85d19ad5af3dc7cbb8252805dc6d585bc8f))
* **oauth:** offer customers a GitHub sign-in entry ([3676c09](https://github.com/mctlhq/mctl-api/commit/3676c091ff6af5d70217aec4ac3ed078ff795642))
* **oauth:** offer customers a GitHub sign-in entry ([6a533d3](https://github.com/mctlhq/mctl-api/commit/6a533d372831b405177c744f62594a5022677ec3))
* **unified-identity:** resolve surface actors and respondents by prn ([c9ed04c](https://github.com/mctlhq/mctl-api/commit/c9ed04c8dfabe69dface6bda1e5a3337d35074ab))
* **unified-identity:** resolve surface actors and respondents by prn ([c72c452](https://github.com/mctlhq/mctl-api/commit/c72c45208a936f785141b546b364984b33cdcc36))
* **zitadelhook:** allowlist new customers accounts by GitHub id ([df80207](https://github.com/mctlhq/mctl-api/commit/df802072de872218b9c49bdc3fd70ec28fc8db11))
* **zitadelhook:** allowlist new customers accounts by GitHub id ([02deaf6](https://github.com/mctlhq/mctl-api/commit/02deaf6ac9852bc7a9efe4dd73bca105002ec8ed))


### Bug Fixes

* **api:** address [#649](https://github.com/mctlhq/mctl-api/issues/649) review on admin principal disable ([9e16900](https://github.com/mctlhq/mctl-api/commit/9e16900cd5714ef66e0a2bf761fb9b5775c5a2d6))
* **oauth:** chooser hint covers returning customers ([ae4424b](https://github.com/mctlhq/mctl-api/commit/ae4424bd80711b2039744f06fbf51cd6a2958b17))
* **oauth:** count customer sign-ins, scope the IdP id boot check ([d9d0f53](https://github.com/mctlhq/mctl-api/commit/d9d0f53305816501620019ace65208b54fb7ab06))
* **oauth:** label customer sign-ins from the token's organization ([16267f3](https://github.com/mctlhq/mctl-api/commit/16267f3132971d411f6246be527af4dfc4d2b406))
* **oauth:** label the account entry "Sign in with MCTL account" ([6fd69e1](https://github.com/mctlhq/mctl-api/commit/6fd69e14a21948bd638ea58a3c0c0f0ece4c9ad9))
* **oauth:** match staff hint wording to the portal chooser ([b33f24d](https://github.com/mctlhq/mctl-api/commit/b33f24d3b1b4a5b4ec2d9d9567b281e3baeae8e2))
* **oauth:** point staff and partners to the account button ([2e66225](https://github.com/mctlhq/mctl-api/commit/2e662250dc00ddcfa7539b3572979eaaf9b7c436))
* **unified-identity:** document 503 for an unresolvable link owner ([cb4f80a](https://github.com/mctlhq/mctl-api/commit/cb4f80a64a6be5a38f463dd953d21629dd5885c0))

## [4.91.0](https://github.com/mctlhq/mctl-api/compare/4.90.0...4.91.0) (2026-10-17)


### Features

* **agents:** issue-363-fix-roadmap-guard-eligible-dereference-a ([7b67d82](https://github.com/mctlhq/mctl-api/commit/7b67d82a344e6ef3993bd067e78f2480e6380045))
* observe verified workspace access for the portal ([0744132](https://github.com/mctlhq/mctl-api/commit/0744132c997725c5367057526d19c9b463d871c3))
* observe workspace readiness for the portal ([142c625](https://github.com/mctlhq/mctl-api/commit/142c625c4ce1f0157e993af67cde9a9f97ecd0df))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-363-fix-roadmap-guard-eligible-dereference-a ([8a23965](https://github.com/mctlhq/mctl-api/commit/8a239650cc7fac96a405364b16201be1f6a84e4d))
* **agents:** address P1/P2 codex findings on issue-363-fix-roadmap-guard-eligible-dereference-a ([64f244b](https://github.com/mctlhq/mctl-api/commit/64f244b2168cbbca183080fd8fc4ae47a86717f5))
* **agents:** address P1/P2 codex findings on issue-363-fix-roadmap-guard-eligible-dereference-a ([27fff9b](https://github.com/mctlhq/mctl-api/commit/27fff9be4802e8d6f56f251ebe5b10889329f93b))
* **agents:** address P1/P2 codex findings on issue-363-fix-roadmap-guard-eligible-dereference-a ([7c6520d](https://github.com/mctlhq/mctl-api/commit/7c6520da08bdc689d1d34f419e49456d62aa7b12))

## [4.90.0](https://github.com/mctlhq/mctl-api/compare/4.89.0...4.90.0) (2026-10-16)


### Features

* **auth:** resolve ZITADEL customers by their proven GitHub id ([5fd878a](https://github.com/mctlhq/mctl-api/commit/5fd878ac0be41e27a2e48c9be9ff658b5ac64576))
* **auth:** resolve ZITADEL customers by their proven GitHub id ([f266b3d](https://github.com/mctlhq/mctl-api/commit/f266b3d04373aadcb57f9bc2de868be0c8135443))
* **helm:** optional envFrom Secrets beyond the two fixed slots ([72cc1e8](https://github.com/mctlhq/mctl-api/commit/72cc1e81de896ca09942a04c8d9d091c8a5f4277))
* **helm:** optional envFrom Secrets beyond the two fixed slots ([cdb82fd](https://github.com/mctlhq/mctl-api/commit/cdb82fd250c46f380d953ac7eb1f08e5b78a9a32))


### Bug Fixes

* **auth:** close the last review nits on customer resolution ([c1e3eca](https://github.com/mctlhq/mctl-api/commit/c1e3ecaac0dbee7873da1521a7591ebd62a5ffe3))
* **auth:** refuse a disabled customer principal on every path ([3ab6c1e](https://github.com/mctlhq/mctl-api/commit/3ab6c1e3a88701cdbd6a586bbd648188e3212ecb))

## [4.89.0](https://github.com/mctlhq/mctl-api/compare/4.88.1...4.89.0) (2026-10-15)


### Features

* **zitadel:** identity hook for the customers org ([ae4ed96](https://github.com/mctlhq/mctl-api/commit/ae4ed9631dc0f12b6fdd71344b2e5a7d88c40f80))
* **zitadel:** identity hook for the customers org ([6df13cc](https://github.com/mctlhq/mctl-api/commit/6df13cc97be82638342eca1f635fd27d79128c61))


### Bug Fixes

* **zitadel:** close review gaps in the identity hook ([b7998e3](https://github.com/mctlhq/mctl-api/commit/b7998e37327352e4e9dbd6ddaff42ac662e93e8e))
* **zitadel:** fail closed on members without a userId ([c155008](https://github.com/mctlhq/mctl-api/commit/c15500886ce63d09146f16d8bad4d0a6dd863ba9))
* **zitadel:** pin github_id and github_login after creation ([495ac19](https://github.com/mctlhq/mctl-api/commit/495ac19f7470e33a91a2e1fec056f811182a9073))

## [4.88.1](https://github.com/mctlhq/mctl-api/compare/4.88.0...4.88.1) (2026-10-14)


### Bug Fixes

* **erpact:** map sites on erpact.online back to their short names ([b3c7b15](https://github.com/mctlhq/mctl-api/commit/b3c7b154500fb52af99e16a6d3403396e51caac3))
* **erpact:** map sites on erpact.online back to their short names ([c78dc85](https://github.com/mctlhq/mctl-api/commit/c78dc85b1074c109198f9890887cdd2e9829985d))

## [4.88.0](https://github.com/mctlhq/mctl-api/compare/4.87.0...4.88.0) (2026-10-13)


### Features

* **api:** audit and gate the legacy approver relay ([#571](https://github.com/mctlhq/mctl-api/issues/571)) ([48140e1](https://github.com/mctlhq/mctl-api/commit/48140e1d8ab027b82f7596a73d6ee20a2ec68598))
* **api:** audit and gate the legacy approver relay ([#571](https://github.com/mctlhq/mctl-api/issues/571)) ([4df8488](https://github.com/mctlhq/mctl-api/commit/4df84888728baca44d12dff6dd70b680c756b8f9))
* **api:** let a DevLoop run approve through its human's aar_ grant ([2f9dc6e](https://github.com/mctlhq/mctl-api/commit/2f9dc6e6f6cb4d6ff7023368c77aefd60764482a))
* **api:** let a DevLoop run approve through its human's aar_ grant ([55f168c](https://github.com/mctlhq/mctl-api/commit/55f168ca8609edc2cd8df5c671fab576b5b47f6e)), closes [#571](https://github.com/mctlhq/mctl-api/issues/571)
* **api:** take the delegated subject from the grant's principal ([901d0e6](https://github.com/mctlhq/mctl-api/commit/901d0e64f474d2e751f2644592596cd3cf19fc77))
* **api:** take the delegated subject from the grant's principal ([6efc0fa](https://github.com/mctlhq/mctl-api/commit/6efc0fafc032323e560d04176e64ba272b99f216))
* **dev-loop:** approve a DevLoop through its we_-bound grant ([b8eb1a1](https://github.com/mctlhq/mctl-api/commit/b8eb1a1f68fdf451989e16283bedb391bfdccb80))
* **dev-loop:** approve a DevLoop through its we_-bound grant ([d2f2c71](https://github.com/mctlhq/mctl-api/commit/d2f2c712e48a27f4557ed6023ac80a8bc2f0e3d1)), closes [#571](https://github.com/mctlhq/mctl-api/issues/571)


### Bug Fixes

* **api:** bind a DevLoop grant's target to its execution ([4e1fd5f](https://github.com/mctlhq/mctl-api/commit/4e1fd5fd6150012c2ec23edeba743f6381609389))
* **api:** refuse an approval grant of another kind before validation ([74f397a](https://github.com/mctlhq/mctl-api/commit/74f397a83464fa51e3e10f8406351acd6eaf9d81))
* count legacy approver relays and parse the flag strictly ([3d6d72a](https://github.com/mctlhq/mctl-api/commit/3d6d72aaf61703423b092214cc812336f8bf6b4e))
* **dev-loop:** let the newest grant decide a DevLoop approval ([6311b05](https://github.com/mctlhq/mctl-api/commit/6311b05a3c35b24f5dfacbb6228c0761b7ea961e))
* **dev-loop:** refuse approval over a denied, spent or expired grant ([dab23f3](https://github.com/mctlhq/mctl-api/commit/dab23f31a059814fb3ef680298c62d0594bbfc30))

## [4.87.0](https://github.com/mctlhq/mctl-api/compare/4.86.0...4.87.0) (2026-10-13)


### Features

* **identity:** serve actor and subject on approvals and identity/self ([55c2d0e](https://github.com/mctlhq/mctl-api/commit/55c2d0ee9d33274334807bf2cb019fe6586b1834))
* **identity:** serve actor and subject on approvals and identity/self ([7f1ce90](https://github.com/mctlhq/mctl-api/commit/7f1ce9051beb6d1603a38ceb09b60aebb8a3cde0))


### Bug Fixes

* **api:** refuse create-tenant when the creator has no principal ([9eeff3a](https://github.com/mctlhq/mctl-api/commit/9eeff3ab30b9ad7ff0fc495be24cde867b8598ed))
* **api:** refuse create-tenant when the creator has no principal ([401e7b0](https://github.com/mctlhq/mctl-api/commit/401e7b0d7ac2fbe16f43bdab734d5023b07269e2)), closes [#377](https://github.com/mctlhq/mctl-api/issues/377)
* **gitops:** publish principal-key gauges from the tenants reader only ([78cb99d](https://github.com/mctlhq/mctl-api/commit/78cb99d04a402d85bcaa8ed23217e3d37079e08c))
* **gitops:** publish principal-key gauges from the tenants reader only ([bd03287](https://github.com/mctlhq/mctl-api/commit/bd032877db4445a84c9b274eeec2441d15670f50)), closes [#377](https://github.com/mctlhq/mctl-api/issues/377)
* **identity:** relay identity/self through the surface gate ([d59743e](https://github.com/mctlhq/mctl-api/commit/d59743e30c440aaaf7258cdacdd9c95fe6bb0e58))

## [4.86.0](https://github.com/mctlhq/mctl-api/compare/4.85.1...4.86.0) (2026-10-13)


### Features

* **api:** resolve a GitHub login to a principal for the portal ([b9a3b1d](https://github.com/mctlhq/mctl-api/commit/b9a3b1d2073b4ac4ce7f6417661d00c4c0d25f8e))
* **api:** resolve a GitHub login to a principal for the portal ([ba42f20](https://github.com/mctlhq/mctl-api/commit/ba42f20f757937e6d24bb9fa431bea9964f2f02d))
* **commerce:** add finite service entitlements and unit allocation ([8725689](https://github.com/mctlhq/mctl-api/commit/87256896af007b1701ca5e188252a3397c16db17))
* **commerce:** add finite service entitlements and unit allocation ([4fbee56](https://github.com/mctlhq/mctl-api/commit/4fbee56e4e4b4f520851ecd87c1e5de741d6480e))


### Bug Fixes

* **api:** answer 413 for an oversized principal-resolve body ([3f3374c](https://github.com/mctlhq/mctl-api/commit/3f3374ce7631ec51f3c4fc10af087d42433ba68e))
* **api:** bound GitHub logins by length, audit as succeeded ([4067438](https://github.com/mctlhq/mctl-api/commit/4067438079abe9c2d6ce7dd5817b4536f0cb98ea))
* **commerce:** add entitlement retire path and terms validation ([847b5cc](https://github.com/mctlhq/mctl-api/commit/847b5ccf9c9f47e4ccaec7c230cc9da978a8bf4e))
* **commerce:** move entitlement gating before reservation and fix replay ([44a1961](https://github.com/mctlhq/mctl-api/commit/44a19611d54ea59c4da92a4035e5a1cc245e1adb))
* **commerce:** release holds on denied auth and gate on exhaustion ([197575d](https://github.com/mctlhq/mctl-api/commit/197575d545a2cea27996164f0731b521a150cc22))
* **commerce:** strengthen entitlement validations and clean up fixture ([d47147d](https://github.com/mctlhq/mctl-api/commit/d47147d585bb2f081330bcad78db5d8d48c36946))

## [4.85.1](https://github.com/mctlhq/mctl-api/compare/4.85.0...4.85.1) (2026-10-13)


### Bug Fixes

* **mcp:** keep a recovered panic's value out of the tool error ([b6b9a24](https://github.com/mctlhq/mctl-api/commit/b6b9a24f08cc25e13804968ff41cb05dd8ffcce2)), closes [#608](https://github.com/mctlhq/mctl-api/issues/608)
* **mcp:** return a tool error for a bad required argument, not a panic ([1c3ee6e](https://github.com/mctlhq/mctl-api/commit/1c3ee6e8e0da3c740bf679d41a029e2ab57f29eb))

## [4.85.0](https://github.com/mctlhq/mctl-api/compare/4.84.0...4.85.0) (2026-10-13)


### Features

* **api:** stamp the creator's principal on create-tenant ([f01a873](https://github.com/mctlhq/mctl-api/commit/f01a87376afc369fc42502921a401d84bfa5161f))
* **api:** stamp the creator's principal on create-tenant ([5432d18](https://github.com/mctlhq/mctl-api/commit/5432d1877749128626072d174dabd2515c02c52a)), closes [#377](https://github.com/mctlhq/mctl-api/issues/377)

## [4.84.0](https://github.com/mctlhq/mctl-api/compare/4.83.0...4.84.0) (2026-10-13)


### Features

* **api:** accept TENANT_AUTHZ_MODE=principal ([8869ac7](https://github.com/mctlhq/mctl-api/commit/8869ac7e48d775a0e5b683e2528e995d17849b9f))
* **api:** accept TENANT_AUTHZ_MODE=principal ([3d78b4e](https://github.com/mctlhq/mctl-api/commit/3d78b4e1496388cb16d9e17817362947e44edf64)), closes [#377](https://github.com/mctlhq/mctl-api/issues/377)
* **auth:** revoke a principal's sessions on identity unlink ([d0d3562](https://github.com/mctlhq/mctl-api/commit/d0d35620b8869dd7570d0e44b8a6dbb55fca90c5))
* **auth:** revoke a principal's sessions on identity unlink ([831d5a3](https://github.com/mctlhq/mctl-api/commit/831d5a3941d80106521771dbc1dd3acc1d25a332)), closes [#377](https://github.com/mctlhq/mctl-api/issues/377)
* **gitops:** read principal membership from a sync snapshot ([#377](https://github.com/mctlhq/mctl-api/issues/377) PR-B 2d) ([c029da4](https://github.com/mctlhq/mctl-api/commit/c029da4d6d7779fda03b5ad3d6b0b8657fc0cbfd))
* **gitops:** read principal membership from a sync snapshot ([#377](https://github.com/mctlhq/mctl-api/issues/377) PR-B 2d) ([b60fb3d](https://github.com/mctlhq/mctl-api/commit/b60fb3d96abde5971c57e605dd3a2759578d80ab))


### Bug Fixes

* **api:** mark a repeated unlink in the audit ([f688edd](https://github.com/mctlhq/mctl-api/commit/f688edd43e719d2fe61a506f94e0c58e9597cbc1))
* **api:** mark a repeated unlink in the audit ([ea5fa85](https://github.com/mctlhq/mctl-api/commit/ea5fa850335ca4aaf25478fb88bdf7453bafbe20)), closes [#377](https://github.com/mctlhq/mctl-api/issues/377)
* **api:** refuse a doomed unlink before revoking sessions ([0200669](https://github.com/mctlhq/mctl-api/commit/0200669b11d9042e647a98113957f44cd63fe686)), closes [#377](https://github.com/mctlhq/mctl-api/issues/377)
* **gitops:** build the principal snapshot inside refresh ([36d1d73](https://github.com/mctlhq/mctl-api/commit/36d1d73990a151592aba698eba3a55d80935fefd))
* **gitops:** build the principal snapshot inside refresh ([60fa189](https://github.com/mctlhq/mctl-api/commit/60fa18908da201ef96bca4cbaf37c704fb7e5b2e)), closes [#377](https://github.com/mctlhq/mctl-api/issues/377)

## [4.83.0](https://github.com/mctlhq/mctl-api/compare/4.82.2...4.83.0) (2026-10-13)


### Features

* **api:** principal mode core for tenant authz ([#377](https://github.com/mctlhq/mctl-api/issues/377) PR-B slice 1) ([0098678](https://github.com/mctlhq/mctl-api/commit/00986785e4e4a99fe800aeb94b388ba3c3889707))
* **api:** relay and delegate by principal ([#377](https://github.com/mctlhq/mctl-api/issues/377) PR-B 2c) ([0e0b8f7](https://github.com/mctlhq/mctl-api/commit/0e0b8f79d35059c5965f8d097f4cc5e2fb2be267))
* **api:** relay and delegate by principal ([#377](https://github.com/mctlhq/mctl-api/issues/377) PR-B 2c) ([b820604](https://github.com/mctlhq/mctl-api/commit/b8206043caf46874dcfdf663772c41944256681c))
* **api:** sign in a ZITADEL-only principal ([#377](https://github.com/mctlhq/mctl-api/issues/377) PR-B 2b) ([9d2f1dc](https://github.com/mctlhq/mctl-api/commit/9d2f1dc441db5b924c98ac98c274cb33a715cade))
* **api:** sign in a ZITADEL-only principal ([#377](https://github.com/mctlhq/mctl-api/issues/377) PR-B 2b) ([edfe66d](https://github.com/mctlhq/mctl-api/commit/edfe66dad2795fb15f3439bdacf54e06d3f01861))
* **auth:** record the principal in local OAuth tokens ([#377](https://github.com/mctlhq/mctl-api/issues/377) PR-B 2a) ([efb2a10](https://github.com/mctlhq/mctl-api/commit/efb2a1091a4741a114d40eb2d666a59edc6a32ce))
* **auth:** record the principal in local OAuth tokens ([#377](https://github.com/mctlhq/mctl-api/issues/377) PR-B 2a) ([36f1a21](https://github.com/mctlhq/mctl-api/commit/36f1a21868d32298211b0e09cd22db8062fba66b))


### Bug Fixes

* **api:** grant no access via the tenant named admins ([8eeb166](https://github.com/mctlhq/mctl-api/commit/8eeb166571a6b630a3e6209d3a377c770ae04c5c))
* **api:** keep admin shadow alive, never admin a relayed caller ([8944431](https://github.com/mctlhq/mctl-api/commit/89444312b356e7124f12aa6647e6a24a5efa6309))
* **api:** list admins in whoami for a principal-mode admin ([3adb362](https://github.com/mctlhq/mctl-api/commit/3adb3629a4803dc6a18a961e21d389b7a47fddee))
* **api:** serve an admin without groups on unreadable membership ([a81b40e](https://github.com/mctlhq/mctl-api/commit/a81b40e85308b9d1068711ca16cfb3f3ee09f745))
* **auth:** confine the token-principal claim, finish switch docs ([c90fe4f](https://github.com/mctlhq/mctl-api/commit/c90fe4f1f7aa09dd33d256bab10f05724d722e47))
* **auth:** refuse login-less refresh outside principal mode ([d58da55](https://github.com/mctlhq/mctl-api/commit/d58da5531899cb42dc036688cd65b804d785d597))
* **auth:** validate the pid at sign-in, test the GitHub callback ([cdee2bf](https://github.com/mctlhq/mctl-api/commit/cdee2bfb666b026227119fa6d02c3bc4c1a438d0))

## [4.82.2](https://github.com/mctlhq/mctl-api/compare/4.82.1...4.82.2) (2026-10-12)


### Bug Fixes

* **audit:** address the [#593](https://github.com/mctlhq/mctl-api/issues/593) review follow-ups ([9ed223e](https://github.com/mctlhq/mctl-api/commit/9ed223ed654d02c841a34da6b024d4effe4ab4f1))
* **audit:** address the [#593](https://github.com/mctlhq/mctl-api/issues/593) review follow-ups ([3a568b9](https://github.com/mctlhq/mctl-api/commit/3a568b960fa1bcddc87e43316052ce7f9f7df038)), closes [#586](https://github.com/mctlhq/mctl-api/issues/586)

## [4.82.1](https://github.com/mctlhq/mctl-api/compare/4.82.0...4.82.1) (2026-10-12)


### Bug Fixes

* **audit:** report a failed audit read as an error, not "no record" ([38c3bff](https://github.com/mctlhq/mctl-api/commit/38c3bffac03be3394da4eb3f55c4968abb80204a))
* **audit:** report a failed audit read as an error, not "no record" ([2b76bbb](https://github.com/mctlhq/mctl-api/commit/2b76bbb30c7d39e554e0fb3db5bae13c1720b839)), closes [#586](https://github.com/mctlhq/mctl-api/issues/586)

## [4.82.0](https://github.com/mctlhq/mctl-api/compare/4.81.1...4.82.0) (2026-10-12)


### Features

* **agents:** issue-585-feat-incidents-store-and-return-trace-id ([7d08afc](https://github.com/mctlhq/mctl-api/commit/7d08afc243acf694907345865b6e8eba48fda265))
* **api:** read-only principal-key plan for tenant members ([400ad7f](https://github.com/mctlhq/mctl-api/commit/400ad7fc3b7e64c3df56653941595b8140176d33)), closes [#377](https://github.com/mctlhq/mctl-api/issues/377)
* **api:** TENANT_AUTHZ_MODE with a shadow comparison ([e3f44e8](https://github.com/mctlhq/mctl-api/commit/e3f44e853f07582fb46d85af75847aabc5859957)), closes [#377](https://github.com/mctlhq/mctl-api/issues/377)
* **gitops:** read tenant membership by principalId ([d92e7b1](https://github.com/mctlhq/mctl-api/commit/d92e7b18b910bdf180e74c3aa8f8f35b273a2179)), closes [#377](https://github.com/mctlhq/mctl-api/issues/377)
* principal-keyed tenant membership with shadow mode ([#377](https://github.com/mctlhq/mctl-api/issues/377) PR-A) ([1aaeef7](https://github.com/mctlhq/mctl-api/commit/1aaeef7fc993fa602fc709f78ef39bde8f24a329))


### Bug Fixes

* **api:** lint on shadow tests; count key errors per cause ([57f32c7](https://github.com/mctlhq/mctl-api/commit/57f32c7736f4a7bd87bb47ce87ee8df47b83aa1f))
* **api:** shadow below the rate limiter; unverified keys block the plan ([3d49bac](https://github.com/mctlhq/mctl-api/commit/3d49bacf817cc5267fc52e4dea10c6e336d6f841))
* **incidents:** address review of trace derivation and dedup ([869866c](https://github.com/mctlhq/mctl-api/commit/869866c99bf93c8499392ff0120f2128603d5b95))
* **incidents:** derive the newest run for deduped argo incidents ([f2472b6](https://github.com/mctlhq/mctl-api/commit/f2472b64f7d326f61fce7ae5162f384f33f9e4dc))

## [4.81.1](https://github.com/mctlhq/mctl-api/compare/4.81.0...4.81.1) (2026-10-12)


### Bug Fixes

* **auth:** a tenant named admins no longer confers platform admin ([12de31c](https://github.com/mctlhq/mctl-api/commit/12de31ca274b2452bef03603dfa42f09a54f6387))
* **auth:** a tenant named admins no longer confers platform admin ([0989555](https://github.com/mctlhq/mctl-api/commit/0989555b657577083c6b1edd4931a082621d10bd))

## [4.81.0](https://github.com/mctlhq/mctl-api/compare/4.80.1...4.81.0) (2026-10-12)


### Features

* **commerce:** accept-only kill switch that keeps reconciliation running ([fefeef1](https://github.com/mctlhq/mctl-api/commit/fefeef11288adeef9decdf75d3e0dae38c9c59f9))
* **commerce:** accept-only kill switch that keeps reconciliation running ([e1bcd89](https://github.com/mctlhq/mctl-api/commit/e1bcd89c2573033b9eb7263d5d83794c91662a2f)), closes [#570](https://github.com/mctlhq/mctl-api/issues/570)


### Bug Fixes

* **mcp:** commerce read tools match the routes they call ([6784a52](https://github.com/mctlhq/mctl-api/commit/6784a52729326bebbcaaa33bde7eae0b23217fd2))

## [4.80.1](https://github.com/mctlhq/mctl-api/compare/4.80.0...4.80.1) (2026-10-11)


### Bug Fixes

* **api:** answer an unmade build check 503 without internal detail ([33803ba](https://github.com/mctlhq/mctl-api/commit/33803bae253507cd7ba6b95e60b892093bfed81f))
* **api:** check build repositories and image names against the caller's team ([402aa51](https://github.com/mctlhq/mctl-api/commit/402aa51e57f7203161c5e1013f20a12bd8b7998f))

## [4.80.0](https://github.com/mctlhq/mctl-api/compare/4.79.0...4.80.0) (2026-10-11)


### Features

* **agents:** issue-569-feat-commerce-receipt-read-and-mcp-tools ([757797a](https://github.com/mctlhq/mctl-api/commit/757797ab451addf30c24c15b523500c8d0f21a5f))
* **agents:** issue-569-feat-commerce-receipt-read-and-mcp-tools ([f8ee316](https://github.com/mctlhq/mctl-api/commit/f8ee3166c90a61c8d3b794682a680d9ecc7fbb89))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-569-feat-commerce-receipt-read-and-mcp-tools ([393fa36](https://github.com/mctlhq/mctl-api/commit/393fa36478dd72ef279d8b93be4921170bee6578))

## [4.79.0](https://github.com/mctlhq/mctl-api/compare/4.78.0...4.79.0) (2026-10-11)


### Features

* **agents:** issue-454-dev-loop-abandon-deferred-p3s-from-the-4 ([e60e051](https://github.com/mctlhq/mctl-api/commit/e60e051d8a9e7248ac1401cda925946fc0cbce35))
* **agents:** issue-454-dev-loop-abandon-deferred-p3s-from-the-4 ([e4a4496](https://github.com/mctlhq/mctl-api/commit/e4a4496fff178e30598a948d92503d4f9302e7da))
* **agents:** issue-559-hardening-constrain-every-operation-para ([a02d885](https://github.com/mctlhq/mctl-api/commit/a02d88513a35f5484bd830bb8ef60bd9b377b73b))


### Bug Fixes

* **api:** normalize the stored domain before remove-custom-domain ([1f375be](https://github.com/mctlhq/mctl-api/commit/1f375bea160218794e8e8b72c14700ed2af6f9a9))
* **mcp:** normalize every hostname submitted to a domain workflow ([d41a4b7](https://github.com/mctlhq/mctl-api/commit/d41a4b73f8b72b7b915266f11e0de2908b091ebb))
* **mcp:** normalize the stored domain before add-custom-domain ([6279ce1](https://github.com/mctlhq/mctl-api/commit/6279ce193e350a7a1943c81b55c3e3478883738d))
* **operations:** match hostname pattern to the domains store rule ([ba5b111](https://github.com/mctlhq/mctl-api/commit/ba5b1117187fb882140abc780056d23f07deae53))
* **operations:** reserve the tenant name platform ([a444c29](https://github.com/mctlhq/mctl-api/commit/a444c2939d007175d8fb4f2afad31c4a234add79))
* **operations:** reserve the tenant name platform ([e11682d](https://github.com/mctlhq/mctl-api/commit/e11682dee46ba9d3a93d53a7437c7bf5f78526a9))

## [4.78.0](https://github.com/mctlhq/mctl-api/compare/4.77.0...4.78.0) (2026-10-11)


### Features

* **commerce:** sign dispatch authorizations behind a fence ([edb6faf](https://github.com/mctlhq/mctl-api/commit/edb6faf78bfaf820982067433dfaf7c7fc6841f3))
* **commerce:** sign dispatch authorizations behind a fence ([22f3b09](https://github.com/mctlhq/mctl-api/commit/22f3b09c98c15e8a8525a2c0c60cc93f4494e83b))


### Bug Fixes

* **commerce:** bind an accepted approval to the call that requested it ([312a44a](https://github.com/mctlhq/mctl-api/commit/312a44a77f9937e59c89ba0a76ad5a632210f8ae))
* **commerce:** bind an accepted approval to the call that requested it ([e3545b7](https://github.com/mctlhq/mctl-api/commit/e3545b7c9fb3dda986aab636f9336c0e9cb90bee))
* **commerce:** refuse boot on a bad dispatch key, install it atomically ([fbdd438](https://github.com/mctlhq/mctl-api/commit/fbdd4385a1eb922bf894d81fc3cd7cec0fff240f))
* **commerce:** refuse boot on a bad dispatch key, install it atomically ([512224e](https://github.com/mctlhq/mctl-api/commit/512224e0405acbb60a9bfaca23ea9b58d738042d))
* **commerce:** scope approval binding by tenant, audit replays ([88cc461](https://github.com/mctlhq/mctl-api/commit/88cc4614389b54ee3025b62b5df6f64f4d4bedaa))

## [4.77.0](https://github.com/mctlhq/mctl-api/compare/4.76.1...4.77.0) (2026-10-11)


### Features

* **agents:** issue-457-mcp-work-items-refuse-non-string-optiona ([d314811](https://github.com/mctlhq/mctl-api/commit/d3148117609695aef04fb2edbd54139fbcc889ea))
* **commerce:** durable commerce ledger for ADR 020 (C2) ([362df56](https://github.com/mctlhq/mctl-api/commit/362df561fe36fad60a36fcf3808f277694ec24cb))
* **commerce:** enforce atomic tenant budgets with simulated authorization ([d815867](https://github.com/mctlhq/mctl-api/commit/d81586790beba06acfdc1d4564da64474bb0a4c5))
* **commerce:** enforce atomic tenant budgets with simulated authorization ([46a5b01](https://github.com/mctlhq/mctl-api/commit/46a5b012d3ed58017b8ee6e28705936a462384c0)), closes [#548](https://github.com/mctlhq/mctl-api/issues/548)


### Bug Fixes

* **agents:** issue-457-mcp-work-items-refuse-non-string-optiona ([a4fe424](https://github.com/mctlhq/mctl-api/commit/a4fe42418b6d6b60f387c472e17537e763c9ef7d))
* **commerce:** guard dispatch on the stored payment fact, close the error vocabulary ([bfef1f9](https://github.com/mctlhq/mctl-api/commit/bfef1f941fee3ced0dcf1b2b8d78f766e170c242)), closes [#548](https://github.com/mctlhq/mctl-api/issues/548)
* **commerce:** refuse a captured payment on the refused phase ([d89a462](https://github.com/mctlhq/mctl-api/commit/d89a4624212d2760c113bd2eca94c33fd485ebb5))
* **commerce:** settle review findings on budget reserve and unknown holds ([6f9b8f1](https://github.com/mctlhq/mctl-api/commit/6f9b8f1e961245b6ebe0e0b0e78e0407a3134bad)), closes [#548](https://github.com/mctlhq/mctl-api/issues/548)
* **operations:** keep secret parameter values out of Workflow specs ([84a6927](https://github.com/mctlhq/mctl-api/commit/84a692739e57b35a199f2936dab655601b919bb8))
* **operations:** keep secret parameter values out of Workflow specs ([61da418](https://github.com/mctlhq/mctl-api/commit/61da41859f2bc4c2adc6d7eec24b7c763f2bb973))
* **operations:** mark the handoff parameter name as not a credential ([044340c](https://github.com/mctlhq/mctl-api/commit/044340c40ccf1105ff862a774adf6d3bf8c4f29d))
* **operations:** refuse secret_env_vars lines with an empty key ([dde57e0](https://github.com/mctlhq/mctl-api/commit/dde57e09783dc8ea3317ecaa67077abbcb522ab3))
* **operations:** refuse secret_env_vars lines without '=' ([bccbb1c](https://github.com/mctlhq/mctl-api/commit/bccbb1cd2d93130530c8b456d8ab36307492985e))
* **operations:** reserve tenant name sync ([5a5d67b](https://github.com/mctlhq/mctl-api/commit/5a5d67b62664b5d6ac91c3fc00c0404101c7646f))
* **operations:** reserve tenant name sync ([fca42f8](https://github.com/mctlhq/mctl-api/commit/fca42f883dda7292f4b0e9fcdae8bf0bf77cab7a))

## [4.76.1](https://github.com/mctlhq/mctl-api/compare/4.76.0...4.76.1) (2026-10-11)


### Bug Fixes

* **api:** check preview-delete's composed name, widen preview_id ([d227fa2](https://github.com/mctlhq/mctl-api/commit/d227fa29e448a42ac41bca9582364b41be663071))
* **api:** keep domain teardown working for reserved service pairs ([691b02a](https://github.com/mctlhq/mctl-api/commit/691b02aa80db37efff4b87669f50941b83ded5c2))
* **api:** verify service ownership and reserve platform app names ([69c4f86](https://github.com/mctlhq/mctl-api/commit/69c4f86ac3de266fdaaf537fa863d2c319d61885))
* **api:** verify service ownership and reserve platform app names ([1fbbc2e](https://github.com/mctlhq/mctl-api/commit/1fbbc2e6d2410cb1a7d3e8f19f5786a023163b0a))

## [4.76.0](https://github.com/mctlhq/mctl-api/compare/4.75.0...4.76.0) (2026-10-10)


### Features

* **agents:** issue-536-fix-api-readyz-must-not-drain-every-repl ([f5baa07](https://github.com/mctlhq/mctl-api/commit/f5baa070ba0f94d648554fa4c171530b26b6a827))


### Bug Fixes

* **api:** keep /readyz 503 until this pod's gitops checkout has synced ([b6bf390](https://github.com/mctlhq/mctl-api/commit/b6bf39015a0b8d05a63b2ad4ef9b90e4f856b31c))
* **api:** serve for a drain delay before closing the listener ([97cc871](https://github.com/mctlhq/mctl-api/commit/97cc87166b00d878b06abd1a87fdb7086cbb2ad3))
* **operations:** reject reserved tenant names in create-tenant validation ([598c515](https://github.com/mctlhq/mctl-api/commit/598c51564a81ab07fe1e7d7e7266c9ef2266b58e))

## [4.75.0](https://github.com/mctlhq/mctl-api/compare/4.74.1...4.75.0) (2026-10-10)


### Features

* **operations:** declare traceparent on investigate and implement ([4e87f20](https://github.com/mctlhq/mctl-api/commit/4e87f20524af467fc2194abf15b3654538d362dc))
* **operations:** declare traceparent on investigate and implement ([72f3603](https://github.com/mctlhq/mctl-api/commit/72f360365b6a494205ed9fd209267a4dbb512e6c))
* **workflows:** report a workflow's trace id in its status ([6314860](https://github.com/mctlhq/mctl-api/commit/63148604b0ea177fd872d056cb55be2496c9dc66))
* **workflows:** report a workflow's trace id in its status ([a925548](https://github.com/mctlhq/mctl-api/commit/a9255484fb739974ef94995afaed38a436a983d1))


### Bug Fixes

* **workflows:** satisfy gocritic weakCond on the traceparent match ([91852a5](https://github.com/mctlhq/mctl-api/commit/91852a582010e2b81bdc40e780894a0ee2866618))

## [4.74.1](https://github.com/mctlhq/mctl-api/compare/4.74.0...4.74.1) (2026-10-10)


### Bug Fixes

* **mcp:** onboarding text points CI deploys at Actions OIDC ([30a3b1a](https://github.com/mctlhq/mctl-api/commit/30a3b1a62196ca1f198e6eb8b7a72d83374806ce))
* **mcp:** onboarding text points CI deploys at Actions OIDC ([3bc792e](https://github.com/mctlhq/mctl-api/commit/3bc792e467c726b207f66c6dfc8d45e72420562d))

## [4.74.0](https://github.com/mctlhq/mctl-api/compare/4.73.0...4.74.0) (2026-10-10)


### Features

* **auth:** GitHub Actions OIDC principal for CI deploys ([2b33b34](https://github.com/mctlhq/mctl-api/commit/2b33b34287f416dbacdf05c995831078e44e1e92))
* **auth:** GitHub Actions OIDC principal for CI deploys ([fb12ce2](https://github.com/mctlhq/mctl-api/commit/fb12ce29c380928a5738557bd491c2d5058ed5e8)), closes [#530](https://github.com/mctlhq/mctl-api/issues/530) [#525](https://github.com/mctlhq/mctl-api/issues/525)


### Bug Fixes

* **api:** require and shape git_tag and dockerfile_path for CI deploys ([2d8d972](https://github.com/mctlhq/mctl-api/commit/2d8d972435833a1d1a3f6fdce463b207ee1b5f45)), closes [#530](https://github.com/mctlhq/mctl-api/issues/530)
* **operations:** keep Workflow labels valid for any caller ID ([cd1f31d](https://github.com/mctlhq/mctl-api/commit/cd1f31d78f90f91afc0ff7981c0519c7e20b44d4)), closes [#530](https://github.com/mctlhq/mctl-api/issues/530)

## [4.73.0](https://github.com/mctlhq/mctl-api/compare/4.72.0...4.73.0) (2026-10-10)


### Features

* **auth:** attribute raw GitHub token verifications by kind ([cddfb5d](https://github.com/mctlhq/mctl-api/commit/cddfb5deb49c4870817bef8b06d31b21efba1fe4))
* **auth:** attribute raw GitHub token verifications by kind ([b721c96](https://github.com/mctlhq/mctl-api/commit/b721c967dcf4cfecdaa5d153febc6ba81a9e52ab))


### Bug Fixes

* **auth:** address review of GitHub token attribution ([dceb645](https://github.com/mctlhq/mctl-api/commit/dceb645edb5b488f5c9cd4129de5788b78f7c063))
* **auth:** count GitHub rate limits as unavailable, sweep sightings ([6ecc4ee](https://github.com/mctlhq/mctl-api/commit/6ecc4ee2825fc9bd8e17417cfcbeac6f71856545))

## [4.72.0](https://github.com/mctlhq/mctl-api/compare/4.71.2...4.72.0) (2026-10-10)


### Features

* **agents:** issue-285-feat-mcp-propagate-otel-span-context-thr ([931162b](https://github.com/mctlhq/mctl-api/commit/931162b3fa8c3697b2a28ad1eeb3637ebeccb618))
* **auth:** no default Dex issuer; unset DEX_ISSUER_URL turns Dex off ([aa4bdd2](https://github.com/mctlhq/mctl-api/commit/aa4bdd2a8acbd8d0b2f4b01102069596ac7bfff7))
* **auth:** no default Dex issuer; unset DEX_ISSUER_URL turns Dex off ([e9f6e26](https://github.com/mctlhq/mctl-api/commit/e9f6e269d84a714791b2b257142bd208b97e2280))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-285-feat-mcp-propagate-otel-span-context-thr ([6a75b6d](https://github.com/mctlhq/mctl-api/commit/6a75b6dea50d1c193c77b1c4d8a06993ed8fb7de))
* **agents:** address P1/P2 codex findings on issue-285-feat-mcp-propagate-otel-span-context-thr ([bc1401f](https://github.com/mctlhq/mctl-api/commit/bc1401f346f237ee2a1da75638a804e1a13fed70))
* **ci:** fix failing required checks on issue-285-feat-mcp-propagate-otel-span-context-thr ([baeadcd](https://github.com/mctlhq/mctl-api/commit/baeadcd7d1535d4a370a14e3ac814ecec21f7116))

## [4.71.2](https://github.com/mctlhq/mctl-api/compare/4.71.1...4.71.2) (2026-10-09)


### Performance Improvements

* **mcp:** snapshot tool count for the owner-only filter ([437167d](https://github.com/mctlhq/mctl-api/commit/437167d8e40985b6346ecc7ab2db48487dec2803))
* **mcp:** snapshot tool count for the owner-only filter ([ca80fa4](https://github.com/mctlhq/mctl-api/commit/ca80fa48ff42a2970851607f885a74caac7b349e)), closes [#513](https://github.com/mctlhq/mctl-api/issues/513)

## [4.71.1](https://github.com/mctlhq/mctl-api/compare/4.71.0...4.71.1) (2026-10-09)


### Bug Fixes

* **mcp:** address review on owner-only call gate and provenance guard ([20b2fc4](https://github.com/mctlhq/mctl-api/commit/20b2fc43b9fd965a469aa32f3accd9bf0001677c))
* **mcp:** report a failed role lookup on erpact tool calls explicitly ([1fa6f42](https://github.com/mctlhq/mctl-api/commit/1fa6f42f5aa12f604b7cd93badbb803a1278fe4f))
* **mcp:** report a failed role lookup on erpact tool calls explicitly ([c108a28](https://github.com/mctlhq/mctl-api/commit/c108a2810f9a7685863b37ff38e6608f0ae620f9))

## [4.71.0](https://github.com/mctlhq/mctl-api/compare/4.70.1...4.71.0) (2026-10-09)


### Features

* **mcp:** show erpact site tools to tenant owners and admins only ([456f2a7](https://github.com/mctlhq/mctl-api/commit/456f2a797e638dc596a2b2a9050b3fa5558914f1))
* **mcp:** show erpact site tools to tenant owners and admins only ([3910d22](https://github.com/mctlhq/mctl-api/commit/3910d22dc5e68825348110b9fa8608ba843be8c4))


### Bug Fixes

* **mcp:** one role lookup per tools/list, no filter without a checker ([e6324da](https://github.com/mctlhq/mctl-api/commit/e6324da9898663e7ae83c0e743e0f37acd3d7f66))
* **mcp:** test the production filter wiring, align visibility with the REST gate ([dcf31c7](https://github.com/mctlhq/mctl-api/commit/dcf31c7ad8554f786ee91f9f47328e3b4a63f7f7))

## [4.70.1](https://github.com/mctlhq/mctl-api/compare/4.70.0...4.70.1) (2026-10-09)


### Bug Fixes

* **vault:** do not panic when the default transport is replaced ([4a0967f](https://github.com/mctlhq/mctl-api/commit/4a0967fd93e1bd2d4f443ced260cde2ae24b6330))
* **vault:** do not panic when the default transport is replaced ([d14beb8](https://github.com/mctlhq/mctl-api/commit/d14beb8d385cf556c39115479f19e45ed81c356a))

## [4.70.0](https://github.com/mctlhq/mctl-api/compare/4.69.2...4.70.0) (2026-10-09)


### Features

* **auth:** share pending authorizations and codes across replicas ([3596f0e](https://github.com/mctlhq/mctl-api/commit/3596f0e322d65441c007730a59555b2600dd1c2f))


### Bug Fixes

* **auth:** bound the pending-authorization store round trips ([4e7d184](https://github.com/mctlhq/mctl-api/commit/4e7d184edd004e8969ee06164c84055953c05b35))
* **readyz:** probe Vault on a fresh connection with a hard cap ([d33bb69](https://github.com/mctlhq/mctl-api/commit/d33bb69d112a4de9540a1854e9b5f32ce903fda0))
* **readyz:** probe Vault on a fresh connection with a hard cap ([0ba2cac](https://github.com/mctlhq/mctl-api/commit/0ba2caceb59982e62ab56593947d54f18dfe61f8))

## [4.69.2](https://github.com/mctlhq/mctl-api/compare/4.69.1...4.69.2) (2026-10-09)


### Bug Fixes

* **erpact:** audit refused duplicates, dial timeout is not unknown ([242e32f](https://github.com/mctlhq/mctl-api/commit/242e32fd7408c1a05e8173ee20091f0fbf4a4378))
* **erpact:** send the deployer the bare label, report a timed-out create as unknown ([93b15dd](https://github.com/mctlhq/mctl-api/commit/93b15dd7b121b0a7799c4a7dc100f8f76957f48b))
* **erpact:** send the deployer the bare label, report a timed-out create as unknown ([c7ff729](https://github.com/mctlhq/mctl-api/commit/c7ff7290548ed3882b88c7e919fd559e747ad710))

## [4.69.1](https://github.com/mctlhq/mctl-api/compare/4.69.0...4.69.1) (2026-10-09)


### Bug Fixes

* **api:** read the erpact deployer token on a live context, close review tails ([6f299e6](https://github.com/mctlhq/mctl-api/commit/6f299e6243ca014206b0df5ac3120fc8c43a4d00))
* **api:** read the erpact deployer token on a live context, close review tails ([97014ce](https://github.com/mctlhq/mctl-api/commit/97014ce3c5ff2dc73072f36e0f1f3eaca18f74fa))

## [4.69.0](https://github.com/mctlhq/mctl-api/compare/4.68.1...4.69.0) (2026-10-08)


### Features

* **api:** list tenant workloads deployed outside the catalogue ([12acbaa](https://github.com/mctlhq/mctl-api/commit/12acbaa2974f96a6248ae6f2438411a4286c5560))
* **api:** list tenant workloads deployed outside the catalogue ([be89400](https://github.com/mctlhq/mctl-api/commit/be894007eb50d4f1e5ae2305c9fe8c62ec50e787)), closes [#485](https://github.com/mctlhq/mctl-api/issues/485)
* **api:** tenant erpact site tools (list, create, status) ([61421c4](https://github.com/mctlhq/mctl-api/commit/61421c4619abba8eb55013f1bafdefa9644639c3))
* **api:** tenant erpact site tools (list, create, status) ([96b9511](https://github.com/mctlhq/mctl-api/commit/96b95110a2ccbd71401ec269e99daeb711a9541d)), closes [#486](https://github.com/mctlhq/mctl-api/issues/486)


### Bug Fixes

* **api:** address review findings on erpact site tools ([060acab](https://github.com/mctlhq/mctl-api/commit/060acab462101c15c210a8de9ee2887ba8fba8ae))
* **api:** attribute by namespace, keep row keys unique, log ArgoCD failures ([199443f](https://github.com/mctlhq/mctl-api/commit/199443f7d9c475b06ad9e7844427799262105761))
* **api:** read the erpact deployer token from Vault, not env ([c69e848](https://github.com/mctlhq/mctl-api/commit/c69e848ac83ffd7d4fc2e944561678e4e56351bf))
* **api:** stop opaque schemes from being read as a host ([4e043e4](https://github.com/mctlhq/mctl-api/commit/4e043e445424ab24d487565a3c337cf08bc05d7f))
* **api:** withhold platform sources on merged rows, name the failed read ([672db07](https://github.com/mctlhq/mctl-api/commit/672db0794d78f5b5a27d873d8eaa923f4184b8b5))

## [4.68.1](https://github.com/mctlhq/mctl-api/compare/4.68.0...4.68.1) (2026-10-06)


### Bug Fixes

* **authz:** enforce tenant member role on write operations ([9e60909](https://github.com/mctlhq/mctl-api/commit/9e60909c09217321614236f1e992803c216e51be))
* **authz:** enforce tenant member role on write operations ([890b675](https://github.com/mctlhq/mctl-api/commit/890b675d085604c63e5f346474163dbc15020f7b)), closes [#478](https://github.com/mctlhq/mctl-api/issues/478)
* **authz:** keep scoped roles apart; take OpenClaw reads off the write gate ([538d022](https://github.com/mctlhq/mctl-api/commit/538d022ca7c7dc38ee1a36aba5451c5dfd1a55a4)), closes [#478](https://github.com/mctlhq/mctl-api/issues/478)

## [4.68.0](https://github.com/mctlhq/mctl-api/compare/4.67.0...4.68.0) (2026-10-05)


### Features

* **agent-registry:** refuse the agent service token on mutations ([ae98314](https://github.com/mctlhq/mctl-api/commit/ae9831463c377892191860ab97b88902e3fc4f2d))
* **agent-registry:** refuse the agent service token on mutations ([4a2829e](https://github.com/mctlhq/mctl-api/commit/4a2829e0222b734949e4f5b2fd987ae0daf8d214))

## [4.67.0](https://github.com/mctlhq/mctl-api/compare/4.66.0...4.67.0) (2026-10-05)


### Features

* **agent-registry:** add least-privilege registry-publisher principal ([84216b6](https://github.com/mctlhq/mctl-api/commit/84216b6f33b898c1e61fe4d7125bf2e8b56bcad0))
* **agent-registry:** add registry-publisher principal ([cae7342](https://github.com/mctlhq/mctl-api/commit/cae73427a9e39ffa5116b12140857dc167d647f3))
* **agent-registry:** confine the publisher to publication routes ([fd4669a](https://github.com/mctlhq/mctl-api/commit/fd4669ab96b6cceddacff103000fff53cd33a4d7))

## [4.66.0](https://github.com/mctlhq/mctl-api/compare/4.65.0...4.66.0) (2026-10-05)


### Features

* **evidence:** ADR 018 Amendment 2 Tier B follow-up ([798d08a](https://github.com/mctlhq/mctl-api/commit/798d08a47ca0d99c976d48d13b67836605b474d8))
* **evidence:** implement ADR 018 Amendment 2 Tier B follow-up ([a113c3e](https://github.com/mctlhq/mctl-api/commit/a113c3e70a04cc790f57bbb5c12c8bdbb1d0f3fa))


### Bug Fixes

* **evidence:** add a total ceiling to the superseded_by scan ([e8eecea](https://github.com/mctlhq/mctl-api/commit/e8eecea0873a48aac152ca4cade54e06f3b24bab))
* **evidence:** cap superseded_by per record and help the planner ([d4af0bb](https://github.com/mctlhq/mctl-api/commit/d4af0bba329ad099ef07eef4772d7572a3a74c0d))
* **evidence:** never link two subject-less envelopes ([eba645b](https://github.com/mctlhq/mctl-api/commit/eba645bb79de37cdc8d369716356ef051cf4bf8f))
* **evidence:** reject malformed query strings on evidence reads ([dbd45d2](https://github.com/mctlhq/mctl-api/commit/dbd45d297b80f247357573a33472d221f760b30b))
* **evidence:** scope superseded_by on the work-item read ([3711935](https://github.com/mctlhq/mctl-api/commit/3711935a02c5025e2eea8ca51f5751feed243fc5))

## [4.65.0](https://github.com/mctlhq/mctl-api/compare/4.64.0...4.65.0) (2026-10-04)


### Features

* **auth:** count mctl-issued JWTs apart from GitHub tokens ([bfa3ef5](https://github.com/mctlhq/mctl-api/commit/bfa3ef519e7924b2168a88c11a4175e77775afa9))
* **auth:** count mctl-issued JWTs apart from GitHub tokens ([dc0448f](https://github.com/mctlhq/mctl-api/commit/dc0448fa95410cf7c5f07981055df5103bb11629)), closes [#467](https://github.com/mctlhq/mctl-api/issues/467)
* **oauth:** ZITADEL upstream for /oauth/authorize behind OAUTH_UPSTREAM ([d464e2a](https://github.com/mctlhq/mctl-api/commit/d464e2a83eea7fcad69d9ec257d4d82b3e3d7b66))


### Bug Fixes

* **api:** answer a revoked or disabled ZITADEL sign-in 403 again ([a761e75](https://github.com/mctlhq/mctl-api/commit/a761e75b8aff114ba92f2891d129352660fc093f)), closes [#467](https://github.com/mctlhq/mctl-api/issues/467)
* **api:** refuse a ZITADEL provider name linking does not write under ([b645756](https://github.com/mctlhq/mctl-api/commit/b645756195e00b66ae3d29b44f75bbd7559d4a7d)), closes [#467](https://github.com/mctlhq/mctl-api/issues/467)
* **auth:** reserve the mctl_oauth provider name ([79b2cc7](https://github.com/mctlhq/mctl-api/commit/79b2cc71b0db5d332c820a163b75d311fcd38214)), closes [#467](https://github.com/mctlhq/mctl-api/issues/467)

## [4.64.0](https://github.com/mctlhq/mctl-api/compare/4.63.1...4.64.0) (2026-10-04)


### Features

* **portal:** enable the four read-only work-item tools on mcp ([6ff9e33](https://github.com/mctlhq/mctl-api/commit/6ff9e33b54ed40bb6563c0ba5f03e9c5382e0ac6))
* **portal:** enable the four read-only work-item tools on mcp ([df37be3](https://github.com/mctlhq/mctl-api/commit/df37be3daf75390d99beed1fd81ad46abae0f22f)), closes [#341](https://github.com/mctlhq/mctl-api/issues/341)


### Bug Fixes

* **identity-link:** steer to the ZITADEL login name, not the e-mail ([404d539](https://github.com/mctlhq/mctl-api/commit/404d539832a16bbb72ba9c3c01c58461babb4679))
* **identity-link:** steer to the ZITADEL login name, not the e-mail ([016ac97](https://github.com/mctlhq/mctl-api/commit/016ac97ac0ec39f114c05d44803553402d194d32)), closes [#462](https://github.com/mctlhq/mctl-api/issues/462)
* **identity-link:** tell the person what to enter at ZITADEL ([c4a686b](https://github.com/mctlhq/mctl-api/commit/c4a686bd38e62693e088560f434535aee3f7b3a9))
* **identity-link:** tell the person what to enter at ZITADEL ([02a8135](https://github.com/mctlhq/mctl-api/commit/02a813519afd78954a1256fca7bf25be10272a23)), closes [#462](https://github.com/mctlhq/mctl-api/issues/462)

## [4.63.1](https://github.com/mctlhq/mctl-api/compare/4.63.0...4.63.1) (2026-10-04)


### Bug Fixes

* **helm:** route /identity through the ingress ([270c990](https://github.com/mctlhq/mctl-api/commit/270c99096b2f40e459844d8bfea0afbb91fafb39))
* **helm:** route /identity through the ingress ([d86cb1f](https://github.com/mctlhq/mctl-api/commit/d86cb1f5b63c078dedea9adca8fdfbaaa7dd8a77))

## [4.63.0](https://github.com/mctlhq/mctl-api/compare/4.62.0...4.63.0) (2026-10-04)


### Features

* **helm:** optional zitadelLinkSecret for the identity link client ([73569c4](https://github.com/mctlhq/mctl-api/commit/73569c43f38e414d273d7b9f8b70dda63163e98e))
* **principals:** explicit ZITADEL identity linking and admin merge ([da9e54f](https://github.com/mctlhq/mctl-api/commit/da9e54fc987fd555d1dc8520fa5476ac7dfb228f))

## [4.62.0](https://github.com/mctlhq/mctl-api/compare/4.61.0...4.62.0) (2026-10-04)


### Features

* **mcp:** expose canonical work items as a second surface ([d180de1](https://github.com/mctlhq/mctl-api/commit/d180de1252ee01e969093f080a2fecb20bcbf8ca))
* **mcp:** expose canonical work items as a second surface ([f41e78b](https://github.com/mctlhq/mctl-api/commit/f41e78ba5bb90d1fc823ea6c786df4f042ebf4d3)), closes [#341](https://github.com/mctlhq/mctl-api/issues/341)


### Bug Fixes

* **api:** refuse create-tenant for a tenant that already exists ([7680577](https://github.com/mctlhq/mctl-api/commit/768057717c66732b079bbd53ee160e78c0c5b151))
* **api:** refuse create-tenant for a tenant that already exists ([bb33ca3](https://github.com/mctlhq/mctl-api/commit/bb33ca33a1a5a08f66c2c57a40598ed9cdf70b07))
* **gitops:** validate the tenant name before reading its path ([f3a18a8](https://github.com/mctlhq/mctl-api/commit/f3a18a89b760c6d7a47f6cb9c538171306ee2058))
* **mcp:** keep work-item ids to one path segment, test the token ([e80cb06](https://github.com/mctlhq/mctl-api/commit/e80cb06b1862d029b6727d95f9146bf9cc953d40)), closes [#341](https://github.com/mctlhq/mctl-api/issues/341)

## [4.61.0](https://github.com/mctlhq/mctl-api/compare/4.60.0...4.61.0) (2026-10-04)


### Features

* **dev-loop:** abandon a DevLoopWorkflow over REST and MCP ([d582573](https://github.com/mctlhq/mctl-api/commit/d582573c583a6c6b2040075bc6d6974a4335bcae))
* **dev-loop:** abandon a DevLoopWorkflow over REST and MCP ([7ddfd4b](https://github.com/mctlhq/mctl-api/commit/7ddfd4b4a4e9887d42f1fedf56f50b6763eac9e4)), closes [#392](https://github.com/mctlhq/mctl-api/issues/392)
* **work-items:** relay read-only work-item history to surfaces ([1169110](https://github.com/mctlhq/mctl-api/commit/116911090c1d96889bd645b3e1fdd59b89636554))
* **work-items:** relay read-only work-item history to surfaces ([7c41730](https://github.com/mctlhq/mctl-api/commit/7c41730614805fb2176fbb5769f281275f650b71)), closes [#436](https://github.com/mctlhq/mctl-api/issues/436)


### Bug Fixes

* **dev-loop:** pin abandon signal to the described run ([238cdad](https://github.com/mctlhq/mctl-api/commit/238cdad382a254d2c46a41988213e358a40b8524))

## [4.60.0](https://github.com/mctlhq/mctl-api/compare/4.59.0...4.60.0) (2026-10-04)


### Features

* **helm:** optional oidcProvidersSecret for MCTL_OIDC_PROVIDERS ([90d7eb7](https://github.com/mctlhq/mctl-api/commit/90d7eb76ef59ba24fecb8fd5cfd58ab39a0beeb4))
* **helm:** optional oidcProvidersSecret for MCTL_OIDC_PROVIDERS ([8d6f11d](https://github.com/mctlhq/mctl-api/commit/8d6f11d2469ecb809d49ee8ccc4238548d370cf6)), closes [#434](https://github.com/mctlhq/mctl-api/issues/434)
* **operations:** forward human_input_responses to investigate ([d3bcaaf](https://github.com/mctlhq/mctl-api/commit/d3bcaafa9a33867cd601e861401e31848c5e3aec))
* **operations:** forward human_input_responses to investigate ([18994c5](https://github.com/mctlhq/mctl-api/commit/18994c5f2f240cafbf6bdab7d441955e87b3fda3))

## [4.59.0](https://github.com/mctlhq/mctl-api/compare/4.58.0...4.59.0) (2026-10-04)


### Features

* **auth:** fail-closed groups for federated OIDC providers (ZITADEL) ([b81704e](https://github.com/mctlhq/mctl-api/commit/b81704e6b090ec3a30824a9497c77632e2b0b823)), closes [#434](https://github.com/mctlhq/mctl-api/issues/434)
* **auth:** register ZITADEL as a federated OIDC provider with enforced audience ([eaf1895](https://github.com/mctlhq/mctl-api/commit/eaf1895958dfaa6682106bce29f57f2e68e63529))
* **helm:** optional surfacePortalTokenSecret for the surface:portal principal ([ae9630a](https://github.com/mctlhq/mctl-api/commit/ae9630ab5edca987ad35a5790fa1f7d85e012548))
* **helm:** optional surfacePortalTokenSecret for the surface:portal principal ([2d4a053](https://github.com/mctlhq/mctl-api/commit/2d4a0532f50d71d644be7c188e748989819a4cb3))


### Bug Fixes

* **auth:** keep Dex slot on array groups, count unreadable claims ([e9276cc](https://github.com/mctlhq/mctl-api/commit/e9276ccdcea4eae3bd5693fc44d04dc899b20117)), closes [#434](https://github.com/mctlhq/mctl-api/issues/434)
* **auth:** read object-shaped groups claims, refuse grant_groups on Dex ([f796533](https://github.com/mctlhq/mctl-api/commit/f7965335deb542d7809ffce85d14b93886aba8a0)), closes [#434](https://github.com/mctlhq/mctl-api/issues/434)

## [4.58.0](https://github.com/mctlhq/mctl-api/compare/4.57.0...4.58.0) (2026-09-30)


### Features

* **agents:** issue-428-feat-unified-identity-delegation-grants ([20e3668](https://github.com/mctlhq/mctl-api/commit/20e36688add7271f58ff0957ff5d9dbc97a3aa2d))
* **agents:** issue-430-feat-work-items-read-canonical-workitem ([3b10d2b](https://github.com/mctlhq/mctl-api/commit/3b10d2b2445654b4f4d14591bc2eedee7f35e3ce))
* **agents:** issue-430-feat-work-items-read-canonical-workitem ([a850004](https://github.com/mctlhq/mctl-api/commit/a8500045d1eb55760a2476cbe29a6c431d7a6ad3))
* **delegation:** add the agentPrincipalGate and NewDelegatedUser (B2) ([a128672](https://github.com/mctlhq/mctl-api/commit/a128672fe20b486baece77b5ceb015724dc61661))
* **delegation:** add the grant resolver package (B1) ([504306e](https://github.com/mctlhq/mctl-api/commit/504306ecd0268d829dc21b9dfd9bdc40499e97bf))
* **delegation:** refuse acting_principal and delegation keys in bodies (B3) ([c3577b1](https://github.com/mctlhq/mctl-api/commit/c3577b16b8808c39a2b080112c6d1c95205ba355))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-428-feat-unified-identity-delegation-grants ([2116ad8](https://github.com/mctlhq/mctl-api/commit/2116ad8c4fa93aff7f4ace76fafd1abf102892b7))
* **agents:** address P1/P2 codex findings on issue-428-feat-unified-identity-delegation-grants ([cdea5b3](https://github.com/mctlhq/mctl-api/commit/cdea5b38eb3af3fe24cd0241965dd327cbcdd3d2))
* **agents:** address P1/P2 codex findings on issue-428-feat-unified-identity-delegation-grants ([9f31763](https://github.com/mctlhq/mctl-api/commit/9f31763dfdf07d0adc0844cb7b391ba2d679167d))
* **delegation:** bind only the delegated subject's own surface identity ([3af537b](https://github.com/mctlhq/mctl-api/commit/3af537b294dcc0031d2e71a93d21774b6a5aa3eb))
* **delegation:** refuse a surface actor binding from an undelegated agent ([ae04191](https://github.com/mctlhq/mctl-api/commit/ae041916bc6f41e6fb63e58d4dda2fc58a12c3af))
* **delegation:** resolve the grant ref as sent, bound it only in audit ([12e5ea1](https://github.com/mctlhq/mctl-api/commit/12e5ea1ff9ecdfd41cc8a3ccf4d63269d7d3c4f6))

## [4.57.0](https://github.com/mctlhq/mctl-api/compare/4.56.0...4.57.0) (2026-09-30)


### Features

* **agents:** issue-376-feat-unified-identity-represent-agent-ac ([73acd14](https://github.com/mctlhq/mctl-api/commit/73acd14837f0575af2e5988833e5de3800a2cfe7))
* **agents:** issue-376-feat-unified-identity-represent-agent-ac ([87297f2](https://github.com/mctlhq/mctl-api/commit/87297f281062a453782f3146dc789ff6aae64dcb))
* **agents:** issue-409-feat-evidence-persist-and-retrieve-seale ([c5bc7f3](https://github.com/mctlhq/mctl-api/commit/c5bc7f388a5399a9bc2035d62d05d6eba52f2827))
* **agents:** issue-409-feat-evidence-persist-and-retrieve-seale ([0af2306](https://github.com/mctlhq/mctl-api/commit/0af2306e3db1f917572d0ec5af113cd2acde2fc4))
* **agents:** issue-421-feat-helm-deliver-mctl-surface-telegram ([d9414f2](https://github.com/mctlhq/mctl-api/commit/d9414f269f3218fcfc5fde42d82fd213bdb749da))
* **agents:** issue-421-feat-helm-deliver-mctl-surface-telegram ([cbdd628](https://github.com/mctlhq/mctl-api/commit/cbdd62879b9472822376c482498e4b4d6aca0cfc))
* **agents:** issue-426-fix-operations-declare-the-devloop-corre ([dffa884](https://github.com/mctlhq/mctl-api/commit/dffa8847789289320cd55c72f439043342b9fdf7))
* **agents:** issue-426-fix-operations-declare-the-devloop-corre ([65323ae](https://github.com/mctlhq/mctl-api/commit/65323ae8eeb396b0a69489ef11216c9cc3352c93))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-376-feat-unified-identity-represent-agent-ac ([5aa4ac9](https://github.com/mctlhq/mctl-api/commit/5aa4ac91469bd4c4c798ddbcabf3f72c7c07fc5b))
* **agents:** address P1/P2 codex findings on issue-376-feat-unified-identity-represent-agent-ac ([5235f4d](https://github.com/mctlhq/mctl-api/commit/5235f4d518ad0b3e65d8c824ab0e7a485e9410d7))
* **agents:** typed code on the agent-run-token registry error ([0638286](https://github.com/mctlhq/mctl-api/commit/06382864de68a77aaa5c6ce4a0fe2997488d3232))
* **evidence:** address review round on the Tier B evidence store ([da0ca20](https://github.com/mctlhq/mctl-api/commit/da0ca20119838d192a5e30424079df59d143e6b1)), closes [#409](https://github.com/mctlhq/mctl-api/issues/409)

## [4.56.0](https://github.com/mctlhq/mctl-api/compare/4.55.0...4.56.0) (2026-09-28)


### Features

* **agents:** issue-417-add-newton-mcp-gateway-to-the-devloop-se ([a744cb3](https://github.com/mctlhq/mctl-api/commit/a744cb3a6a418ad5af6728b1bfa368829b644e42))
* **agents:** issue-417-add-newton-mcp-gateway-to-the-devloop-se ([19fc495](https://github.com/mctlhq/mctl-api/commit/19fc495a04d5b0cf9932f395482a438c11120385))

## [4.55.0](https://github.com/mctlhq/mctl-api/compare/4.54.0...4.55.0) (2026-09-27)


### Features

* **agents:** issue-287-mctl-trigger-issue-with-use-temporal-tru ([f4db203](https://github.com/mctlhq/mctl-api/commit/f4db2031215bb6916ae507d9585a994931f3f3fc))
* **agents:** issue-287-mctl-trigger-issue-with-use-temporal-tru ([7512b9e](https://github.com/mctlhq/mctl-api/commit/7512b9e8056a48c58319a197e604f6a31ec8929f))
* **agents:** issue-374-feat-unified-identity-introduce-a-swappa ([4ae298c](https://github.com/mctlhq/mctl-api/commit/4ae298cd4cb4574da58ea92837982b7a944d3b39))
* **agents:** issue-374-feat-unified-identity-introduce-a-swappa ([6849319](https://github.com/mctlhq/mctl-api/commit/684931993b95a397fffed8c11d540f1dae2469c8))
* **agents:** issue-402-feat-usage-persist-temporal-run-id-in-th ([7e62dcc](https://github.com/mctlhq/mctl-api/commit/7e62dcc62756384d63f608fc41dc2ba12150afe1))
* **agents:** issue-402-feat-usage-persist-temporal-run-id-in-th ([9673297](https://github.com/mctlhq/mctl-api/commit/9673297505c1409bffe5e1633753f089e8c68d58))
* **agents:** issue-403-feat-usage-mount-the-usage-price-catalog ([c9edc41](https://github.com/mctlhq/mctl-api/commit/c9edc41eb4cc35063d00bf3abaad69ef5b97fcb9))
* **agents:** issue-403-feat-usage-mount-the-usage-price-catalog ([b4f54ba](https://github.com/mctlhq/mctl-api/commit/b4f54ba82859e158c0681bcbb569c2d5f80b8a76))
* **agents:** issue-411-fix-auth-oauth-sessions-keep-tenant-grou ([5e4aa53](https://github.com/mctlhq/mctl-api/commit/5e4aa5303fe594e7913294a9236eea5fd605c22e))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-287-mctl-trigger-issue-with-use-temporal-tru ([b8be2ae](https://github.com/mctlhq/mctl-api/commit/b8be2ae319b127c66f617a99acbb57ccf726c519))
* **agents:** address P1/P2 codex findings on issue-374-feat-unified-identity-introduce-a-swappa ([6870b55](https://github.com/mctlhq/mctl-api/commit/6870b55ea1c65ee064fbb338a25a7fb1be7d94c8))
* **agents:** address P1/P2 codex findings on issue-374-feat-unified-identity-introduce-a-swappa ([8f384f9](https://github.com/mctlhq/mctl-api/commit/8f384f97419b73afd71335b8858160758298564e))
* **auth:** bound busy-beyond-grace; login skips negative cache ([32a1ad1](https://github.com/mctlhq/mctl-api/commit/32a1ad1e4e3df29c0c43a164f5a792f65f16c9a4))
* **auth:** busy bypasses grace; login waits; keep snapshot on fallback ([6df9748](https://github.com/mctlhq/mctl-api/commit/6df9748b738548c83345a4c9d580c30e5113dea4))
* **auth:** fall back to the subject when no display claim matches ([58d4d32](https://github.com/mctlhq/mctl-api/commit/58d4d3254f0e0e56d1239d28faa158bd0a1056ea))
* **auth:** harden the group-resolution failure path on the request hot path ([724d24d](https://github.com/mctlhq/mctl-api/commit/724d24d6d97f1920ef0b820447759ffd04f6dddb))
* **auth:** keep admins on the Dex canary; name dex replaces the shim on any issuer ([0a19ea5](https://github.com/mctlhq/mctl-api/commit/0a19ea5cb99bc7e96f55902d502f26b21be07e64))
* **auth:** let MCTL_FEDERATION_DISABLED roll back a refused federation config ([20428bf](https://github.com/mctlhq/mctl-api/commit/20428bfbfe2e112493ea097fd4d9980b902ae127))
* **auth:** re-resolve tenant groups on OAuth refresh and validate ([51c2533](https://github.com/mctlhq/mctl-api/commit/51c2533dbe9e93d11750657c0618365f4336810c))
* **ci:** fix failing required checks on issue-403-feat-usage-mount-the-usage-price-catalog ([cdec195](https://github.com/mctlhq/mctl-api/commit/cdec195e6ef88909016bcfee4fed5149efb2e0d7))
* **lint:** put the exitAfterDefer nolint on the os.Exit it reports ([377f55c](https://github.com/mctlhq/mctl-api/commit/377f55c013dd80637df57640cccfc7f94b474a7d))
* **operations:** tenant ops no longer claim the shared argocd/values.yaml ([9334275](https://github.com/mctlhq/mctl-api/commit/9334275545b6663b3178a6ae0b32f11f5444a786))
* **operations:** tenant ops no longer claim the shared argocd/values.yaml ([88ef1d8](https://github.com/mctlhq/mctl-api/commit/88ef1d819f65f42bfbf3ef5f59c70b0e3d32bca2))

## [4.54.0](https://github.com/mctlhq/mctl-api/compare/4.53.0...4.54.0) (2026-09-26)


### Features

* **oauth:** persist dynamic client registrations for the Cloudflare portal (DCR) ([abfdb29](https://github.com/mctlhq/mctl-api/commit/abfdb29d26385b7d40f50fc9142f8eb31d3865af))
* **oauth:** persist dynamic client registrations, idempotent per metadata ([8d3a185](https://github.com/mctlhq/mctl-api/commit/8d3a1854e13876bcafb091654fca24de07aba4c3)), closes [#395](https://github.com/mctlhq/mctl-api/issues/395)


### Bug Fixes

* **ci:** portal allowlist dispatch runs from main only; link the vendor run ([3e2e020](https://github.com/mctlhq/mctl-api/commit/3e2e020beb42081058e6258b04ee9e3d0f2ebdc2))
* **mcp:** apply the reason floor to every allowlist entry ([473df1e](https://github.com/mctlhq/mctl-api/commit/473df1e3f8bda7c16db1ad777b4fc135de0406b1))
* **mcp:** give every portal allowlist entry a reason ([e4ed099](https://github.com/mctlhq/mctl-api/commit/e4ed099d8996817b9ca33e8ab9bc9540326b0fd7))
* **mcp:** give every portal allowlist entry a reason ([cf2dfc2](https://github.com/mctlhq/mctl-api/commit/cf2dfc25d463fd5e566067e693f61512d9bcfea8))
* **oauth:** bound client-store lookups and keep used DCR clients under churn ([e2e6d59](https://github.com/mctlhq/mctl-api/commit/e2e6d59b15d3e9d29f78fee2de009742f8297ae1))

## [4.53.0](https://github.com/mctlhq/mctl-api/compare/4.52.1...4.53.0) (2026-09-24)


### Features

* **usage:** execution_id and correlation shapes for the usage ledger (mctl-agents[#499](https://github.com/mctlhq/mctl-api/issues/499)) ([6c252a0](https://github.com/mctlhq/mctl-api/commit/6c252a0b28283960d967d38d1ac68fa17f79a909))
* **usage:** execution_id and validated correlation fields (mctl-agents[#499](https://github.com/mctlhq/mctl-api/issues/499)) ([88e0d2b](https://github.com/mctlhq/mctl-api/commit/88e0d2bcd46dc04fdb37519e5e9bd2c4f6c3defb))

## [4.52.1](https://github.com/mctlhq/mctl-api/compare/4.52.0...4.52.1) (2026-09-24)


### Bug Fixes

* **readyz:** keep a pod out of readiness while a configured store failed init ([06ba9d4](https://github.com/mctlhq/mctl-api/commit/06ba9d45fdf5a6ab91340dbf44d8f13a1b0c8b86))
* **readyz:** keep a pod out of readiness while a configured store failed init ([da0de45](https://github.com/mctlhq/mctl-api/commit/da0de45ff570e1f3b13929b7a054889ae11a23cc))

## [4.52.0](https://github.com/mctlhq/mctl-api/compare/4.51.0...4.52.0) (2026-09-24)


### Features

* **helm:** optional usageWriterTokenSecret for MCTL_USAGE_WRITER_TOKEN ([e605b78](https://github.com/mctlhq/mctl-api/commit/e605b78dee75bc01cd6e9b366c27abde054b231e))
* **principals:** canonical principal model, phase 1 ([#373](https://github.com/mctlhq/mctl-api/issues/373)) ([679d6a6](https://github.com/mctlhq/mctl-api/commit/679d6a6fb214fbf196114960a625fa11bb6e8bd9))
* **principals:** canonical principal model, phase 1 ([#373](https://github.com/mctlhq/mctl-api/issues/373)) ([cd6857d](https://github.com/mctlhq/mctl-api/commit/cd6857d7de3f50db237e75fc5d0dcdce1aeadb98))
* **principals:** dual-write principal ids next to actor strings ([44d8e4f](https://github.com/mctlhq/mctl-api/commit/44d8e4ff2ae4c31b77921c9f415f528008bef278))
* **principals:** dual-write principal ids next to actor strings ([#373](https://github.com/mctlhq/mctl-api/issues/373) phase 1) ([7cc9e64](https://github.com/mctlhq/mctl-api/commit/7cc9e6478ec08f5d3241b2c3c4eaec0777057b97))
* **usage:** least-privilege usage-writer principal with usage:write ([8ad3c50](https://github.com/mctlhq/mctl-api/commit/8ad3c5057484c84ff130f154f854db6cb2947c26))
* **usage:** least-privilege usage-writer principal with usage:write (.github[#50](https://github.com/mctlhq/mctl-api/issues/50) B) ([56b0403](https://github.com/mctlhq/mctl-api/commit/56b04031ef4a939d893f03458be3dac6101fc47a))


### Bug Fixes

* **operations:** declare the mctl-agents release pin parameters ([a99810e](https://github.com/mctlhq/mctl-api/commit/a99810ece409cc842e4827e10c5ba4fb2bff995b)), closes [#372](https://github.com/mctlhq/mctl-api/issues/372)
* **operations:** forward DevLoop release pins to mctl-agents workflows ([a691fc6](https://github.com/mctlhq/mctl-api/commit/a691fc6148d3cf267c78489611234b23a018db8a))
* **principals:** bound resolution, guard revoke, mirror past a bad link ([c20ed5c](https://github.com/mctlhq/mctl-api/commit/c20ed5c757c179ba39b3ad757b0227e533117fce))
* **principals:** explicit lifecycle caller, DecidedViaPrincipalID, relay test ([e138a09](https://github.com/mctlhq/mctl-api/commit/e138a09c55446d88b8c331bd85316f22ad760395))
* **principals:** refuse revoked relays, serialize GitHub login claims ([a8e31af](https://github.com/mctlhq/mctl-api/commit/a8e31afcb689b2001f9382e6b2e1d9af0d11bd2e))
* **principals:** remember failures briefly, let reserved-surface revokes through ([1acfaf7](https://github.com/mctlhq/mctl-api/commit/1acfaf7ff46b961e6f3cdaca0032654ecd96849a))

## [4.51.0](https://github.com/mctlhq/mctl-api/compare/4.50.0...4.51.0) (2026-09-23)


### Features

* **agents:** issue-294-feat-lifecycle-ownership-guarded-operato ([945fa83](https://github.com/mctlhq/mctl-api/commit/945fa832fc7f20c57716aec428291a4b79db79c7))
* **agents:** issue-335-feat-operations-allow-work-item-id-and-e ([769a7de](https://github.com/mctlhq/mctl-api/commit/769a7de900e97438892206e5814fbb39c47ec975))
* **approvals:** durable single-use action approval requests ([2fa5da1](https://github.com/mctlhq/mctl-api/commit/2fa5da17d98ffdd72ad84c046bf87316b481b2b7))
* **approvals:** durable single-use action approval requests ([#366](https://github.com/mctlhq/mctl-api/issues/366)) ([166a6c2](https://github.com/mctlhq/mctl-api/commit/166a6c28ae9ae988300c19becdb10b4a14168903))
* **human-input:** response endpoint with idempotent, recoverable delivery ([e8d4854](https://github.com/mctlhq/mctl-api/commit/e8d4854e00ed0242f07509e31eb7f01f0efc123f))
* **human-input:** response endpoint with idempotent, recoverable delivery ([f97e733](https://github.com/mctlhq/mctl-api/commit/f97e733596a5dc13f83ad0eaebfc73028ae681d8))
* **human-input:** verified read model for DevLoop human-input requests ([d3fe2c6](https://github.com/mctlhq/mctl-api/commit/d3fe2c64e42c31ac245c8febb84afc7fe662ea6f))
* **human-input:** verified read model for DevLoop human-input requests ([4511e82](https://github.com/mctlhq/mctl-api/commit/4511e8204b8346ef3cf0d96aa95272fbfa33ebe4))
* **operations:** allow work_item_id and execution_id on mctl-agents-investigate ([28d132e](https://github.com/mctlhq/mctl-api/commit/28d132edda99a74ab90f7bb4db6870b57c885ee2))
* **roadmap:** governed epic wave start ([#334](https://github.com/mctlhq/mctl-api/issues/334)) ([c0379a3](https://github.com/mctlhq/mctl-api/commit/c0379a3ba3659ead76e36df791daa1ede14ac98f))
* **roadmap:** governed epic wave start ([#334](https://github.com/mctlhq/mctl-api/issues/334)) ([be13e0c](https://github.com/mctlhq/mctl-api/commit/be13e0c87de1eb2c2876c27e35aa8b86a26b3fb6))
* **roadmap:** read-only epic status and ready work items ([#333](https://github.com/mctlhq/mctl-api/issues/333)) ([2717a3e](https://github.com/mctlhq/mctl-api/commit/2717a3ed5cfdd153a47a3b0c000c9419c6db25f9))
* **roadmap:** read-only epic status and ready work items ([#333](https://github.com/mctlhq/mctl-api/issues/333)) ([a36ebcc](https://github.com/mctlhq/mctl-api/commit/a36ebcc24af4559c3584a7ba57b08e6e5d65b7c6))
* **roadmap:** refuse a governed wave for a paused or completed epic ([5235297](https://github.com/mctlhq/mctl-api/commit/5235297352df01186c28cbf363287e86c4a25a1d))
* **roadmap:** refuse a wave for a paused or completed epic ([7ab6e32](https://github.com/mctlhq/mctl-api/commit/7ab6e329ffad226ce0134c12e3425607d727ba5b))
* **surface-identity:** per-surface principals and possession-proof links ([#350](https://github.com/mctlhq/mctl-api/issues/350), 1/2) ([3eb2eaa](https://github.com/mctlhq/mctl-api/commit/3eb2eaa686b0a68a7de422661fa6f2356621cf70))
* **surface-identity:** per-surface principals and possession-proof links ([#350](https://github.com/mctlhq/mctl-api/issues/350)) ([8d6e055](https://github.com/mctlhq/mctl-api/commit/8d6e055ad4edb16370735e207a7d491fb445bca2))
* **surface-identity:** relay a surface principal to the linked human ([#350](https://github.com/mctlhq/mctl-api/issues/350)) ([56d73f2](https://github.com/mctlhq/mctl-api/commit/56d73f2a34ca864205921417a73bcba7c9f232a3))
* **surface-identity:** relay a surface principal to the linked human ([#350](https://github.com/mctlhq/mctl-api/issues/350)) ([8cc0b9f](https://github.com/mctlhq/mctl-api/commit/8cc0b9f74f10182758c95069099a427667aa2f8d))
* **usage:** add the model usage and cost ledger ([c963963](https://github.com/mctlhq/mctl-api/commit/c963963ac5a944c1f022d83076db36f8e2b4bea0))
* **usage:** add the model usage and cost ledger ([478bb6a](https://github.com/mctlhq/mctl-api/commit/478bb6ad186f670a8bea2ed88f02d148a5ae695c))
* **work-items:** sealed ContextSnapshot store, one per execution ([10bc4cd](https://github.com/mctlhq/mctl-api/commit/10bc4cde1434b9c5a89d5b8effbbfb0eddc91c3b))
* **work-items:** sealed ContextSnapshot store, one per execution ([2aca86d](https://github.com/mctlhq/mctl-api/commit/2aca86d9142b662a46f7a56c93ae1d9b444e8ba7))
* **work-items:** surface-originated execution requests with platform-owned identity ([5ee21e9](https://github.com/mctlhq/mctl-api/commit/5ee21e923dd6cfb10eaf2ae1ea06a95bbf62aa80))
* **work-items:** surface-originated execution requests with platform-owned identity ([29c8512](https://github.com/mctlhq/mctl-api/commit/29c851273b423a9c24045c7e04c544d1b84f22b0))
* **work-items:** workitem/v1 REST routes, wiring and OpenAPI ([#349](https://github.com/mctlhq/mctl-api/issues/349)) ([4786233](https://github.com/mctlhq/mctl-api/commit/478623363df82eca6a5943863e31f7c64a8f14f7))
* **work-items:** workitem/v1 REST routes, wiring and OpenAPI ([#349](https://github.com/mctlhq/mctl-api/issues/349)) ([b2c9e82](https://github.com/mctlhq/mctl-api/commit/b2c9e826d46ff2c2c657d28e0b7a3fef20657607))
* **workitems:** workitem/v1 store, transition table and idempotency ([#349](https://github.com/mctlhq/mctl-api/issues/349)) ([2557a89](https://github.com/mctlhq/mctl-api/commit/2557a89ae30a5604ea7c46370df4af7da82d52e1))
* **workitems:** workitem/v1 store, transition table and idempotency ([#349](https://github.com/mctlhq/mctl-api/issues/349)) ([4ad909e](https://github.com/mctlhq/mctl-api/commit/4ad909e33f642f63779b44bc48778883d16500a5))


### Bug Fixes

* **approvals:** secret-scan approval text, audit refusals ([#366](https://github.com/mctlhq/mctl-api/issues/366)) ([7a3dcb1](https://github.com/mctlhq/mctl-api/commit/7a3dcb14a803322edbc2763ce1ab4c7524d2fa79))
* **human-input:** acceptance is per request; audit each outcome once ([36eb279](https://github.com/mctlhq/mctl-api/commit/36eb279f75a9f800c83ac1c7df71f56b62d6548e))
* **human-input:** attribute redelivery audits; claim retry; durable writes ([faf9a1c](https://github.com/mctlhq/mctl-api/commit/faf9a1c901ef3dab162b5040431ab0fc430b4efe))
* **human-input:** audit override attempts; bound confirmation; retention ([27b683f](https://github.com/mctlhq/mctl-api/commit/27b683f87700305b0da67b9bb0ac2c512de42bf2))
* **human-input:** decide expiry before Temporal on GET too; pin routes ([1799892](https://github.com/mctlhq/mctl-api/commit/179989269aa97a315ef2448170d5bc972124b344))
* **human-input:** report skipped documents; expired outlives retention ([ad3e3cc](https://github.com/mctlhq/mctl-api/commit/ad3e3ccb63a4961b0522c0166eddf52fa7d879f3))
* **human-input:** terminal state outlives expiry; verify question_hash ([0a68bc1](https://github.com/mctlhq/mctl-api/commit/0a68bc1af55dbe03c773753cb2d15991e48f7df1))
* **human-input:** verified GitHub identity, bounded pending list ([567073b](https://github.com/mctlhq/mctl-api/commit/567073b34779b8592f54431803c0cc5ffdd0d1f1))
* **lifecycle:** RetryHandoff must move last_seen_at, not just the handoff clock ([3bd107d](https://github.com/mctlhq/mctl-api/commit/3bd107d0c8fdad4972f2c9e4556795e1797c631d))
* **roadmap:** audit every refused wave execution ([59b1502](https://github.com/mctlhq/mctl-api/commit/59b150293620101352e7318e0a2637d28a0cebe4))
* **roadmap:** check the epic refusal before reading its details ([3199b06](https://github.com/mctlhq/mctl-api/commit/3199b062c196e4caf330321354401f154b7cb8d6))
* **roadmap:** keep wave call bound under WriteTimeout; hint wave_execution_disabled ([f0d7dff](https://github.com/mctlhq/mctl-api/commit/f0d7dff4f097bb5860f56b27e2f14b2ed4546952))
* **roadmap:** no fork per request, boolean required_only, typed MCP errors ([fd9bbb1](https://github.com/mctlhq/mctl-api/commit/fd9bbb15e4962e29f215a49ad941b28ab0055103))
* **roadmap:** one epic per root issue; sized volume and template for the checkout ([30455d4](https://github.com/mctlhq/mctl-api/commit/30455d401e18166c9b0fd588128279696287b70e)), closes [#333](https://github.com/mctlhq/mctl-api/issues/333)
* **roadmap:** one epic per root issue; sized volume for the checkout ([2534f0c](https://github.com/mctlhq/mctl-api/commit/2534f0cdc370d16e9b21e096abc2b1821cad02f8))
* **roadmap:** per-call budgets under a wave ceiling; gofmt ([b7e3838](https://github.com/mctlhq/mctl-api/commit/b7e3838794d0cb58940885ca4f7f685ee954b157))
* **roadmap:** per-item start timeout, total invalid-selection answer ([abb24f7](https://github.com/mctlhq/mctl-api/commit/abb24f7e39367a4f0ad774458a41a370dc613b8e))
* **roadmap:** pin route registration; fold the duplicate guard; own HEAD only ([639bdcc](https://github.com/mctlhq/mctl-api/commit/639bdccd877970f4f063f3b172cd618fee5d3ee5))
* **roadmap:** satisfiable execute schema, fail-closed skew, audited validation ([7113eaa](https://github.com/mctlhq/mctl-api/commit/7113eaa8fd1e85021490d52d00826ab52bd08784))
* **surface-identity:** [#358](https://github.com/mctlhq/mctl-api/issues/358) review follow-ups ([#350](https://github.com/mctlhq/mctl-api/issues/350)) ([2c17419](https://github.com/mctlhq/mctl-api/commit/2c174193e2efb3d64e4fef4e96ab6176c6fb54ea))
* **surface-identity:** bound the gate's link lookup by the request timeout ([#350](https://github.com/mctlhq/mctl-api/issues/350)) ([06d16ba](https://github.com/mctlhq/mctl-api/commit/06d16ba6ff40f1f08cd5f07f7563bdf7d1abbb97))
* **surface-identity:** per-end-user rate limits, strict body, locked redeem ([#350](https://github.com/mctlhq/mctl-api/issues/350)) ([4847245](https://github.com/mctlhq/mctl-api/commit/48472453d47cb4e0d8e666b54241f97c45234983))
* **surface-identity:** relay grants no tenant on a failed lookup; audit every refusal ([#350](https://github.com/mctlhq/mctl-api/issues/350)) ([71207fd](https://github.com/mctlhq/mctl-api/commit/71207fdcb7a99104564b272813688753926d58c6))
* **surface-identity:** vet the actor before it keys a limiter; cap each surface ([#350](https://github.com/mctlhq/mctl-api/issues/350)) ([d224d48](https://github.com/mctlhq/mctl-api/commit/d224d48c3ced4315ac11c09f859f58c1714ceaf4))
* **usage:** address review round 1 — 5 P2 and 4 P3 ([5d56091](https://github.com/mctlhq/mctl-api/commit/5d56091d31e43a72d4628c1a232c8fcc72f70951))
* **usage:** address review round 2 — 1 P2 and 5 P3 ([56cac52](https://github.com/mctlhq/mctl-api/commit/56cac52a345fa1f6d0d89aa2244454015af400ab))
* **usage:** serialise the store results instead of rebuilding them by hand ([e681181](https://github.com/mctlhq/mctl-api/commit/e681181d6aeeba2083c80f04149b48680060a132))
* **usage:** strengthen the privacy guard and finish the serialisation fix ([3b238a3](https://github.com/mctlhq/mctl-api/commit/3b238a3ffdd1ac5618c4db30aa97b3de8c190c15))
* **work-items:** constant-time claim token, nil-safe lease check ([#368](https://github.com/mctlhq/mctl-api/issues/368)) ([a58a4b0](https://github.com/mctlhq/mctl-api/commit/a58a4b06efe1267be461d8a80148c423ba8fcb3f))
* **work-items:** log store errors, hash keys canonically, tighten inputs ([5100cc0](https://github.com/mctlhq/mctl-api/commit/5100cc02cf91f5635725988e3745f64bc854fc5c))
* **work-items:** map ErrExternalKeyInUse to 409 external_key_in_use ([#349](https://github.com/mctlhq/mctl-api/issues/349)) ([df14525](https://github.com/mctlhq/mctl-api/commit/df14525203a9f30ddb4811f6ea67828440cf2cf9))
* **work-items:** scope snapshot ids to the execution; stricter replay and input checks ([7425a5a](https://github.com/mctlhq/mctl-api/commit/7425a5ac224493a434f9ee8fd03bd30a6f43db51))
* **work-items:** store the resolved prior execution; list snapshots without bytes ([5a945d3](https://github.com/mctlhq/mctl-api/commit/5a945d3042bea53900f2ed3cda682840969124b3))
* **work-items:** truncate inbound request ids; keys bound to the principal ([#349](https://github.com/mctlhq/mctl-api/issues/349)) ([35a1b1f](https://github.com/mctlhq/mctl-api/commit/35a1b1f622a850f5a7b757a753f691876b9811ab))
* **work-items:** WORK_ITEMS_DISABLED errs toward off; document surface-refs key ([609f3f3](https://github.com/mctlhq/mctl-api/commit/609f3f3963770e6f4b08139df722dbdb540601e8))
* **workitems:** bind idempotency keys to the principal; let waiting items resume ([#349](https://github.com/mctlhq/mctl-api/issues/349)) ([964f2a8](https://github.com/mctlhq/mctl-api/commit/964f2a8bc54f1259301b733c867f8010b8d08942))
* **workitems:** lock the external_key match; document list and supersede edges ([60dfd69](https://github.com/mctlhq/mctl-api/commit/60dfd6951739ff4e3cb85e1c98a31dada7dcb822))
* **workitems:** record create keys on dedupe, type resume ref clashes ([#349](https://github.com/mctlhq/mctl-api/issues/349)) ([bbb6cc3](https://github.com/mctlhq/mctl-api/commit/bbb6cc3d26517775ed3ca2300eb35a5aa3cdcdc5))
* **workitems:** scope external_key dedupe to work the caller could open ([#349](https://github.com/mctlhq/mctl-api/issues/349)) ([443d494](https://github.com/mctlhq/mctl-api/commit/443d4945ec7dd68aebae2c9480acabb91a59a312))
* **workitems:** upgrade earlier branch schemas; scope first-run resume to waiting ([#349](https://github.com/mctlhq/mctl-api/issues/349)) ([e21a498](https://github.com/mctlhq/mctl-api/commit/e21a4985cb18e9d7e14d56f4bde5c2da90f7e7b9))

## [4.50.0](https://github.com/mctlhq/mctl-api/compare/4.49.0...4.50.0) (2026-09-19)


### Features

* **agents:** issue-283-feat-agent-platform-publish-and-resolve ([4da4d74](https://github.com/mctlhq/mctl-api/commit/4da4d74f917e8f2a001de1fd42be3833a08bef16))
* **agents:** issue-283-feat-agent-platform-publish-and-resolve ([30b6cdf](https://github.com/mctlhq/mctl-api/commit/30b6cdfa736af1348b33c4dcf7f2a0eb254cd581))


### Bug Fixes

* **agent-platform:** make the error mapping the only list, so a fix reaches the wire ([1caf59b](https://github.com/mctlhq/mctl-api/commit/1caf59b2de93169a8e5d6c4441f1b042afcc51a3))
* **agent-platform:** move the spec check and the binding_source default into the store ([347ff02](https://github.com/mctlhq/mctl-api/commit/347ff02afc06ae661fb88e0cb75d8075255ed8ee))
* **agent-platform:** read the package source through a rooted FS in the sentinel guard ([253856a](https://github.com/mctlhq/mctl-api/commit/253856acab231692ec85ab784e8ccfb6599a5c84))
* **agent-platform:** report a non-object spec as the client error it is ([7371e17](https://github.com/mctlhq/mctl-api/commit/7371e17a80d070b190e126a6e7dbbdda9bc64cc0))
* **agent-platform:** validate the version being published, and tell the two resolve 404s apart ([724bcb1](https://github.com/mctlhq/mctl-api/commit/724bcb1ff7888f0ce64253b2e88c0654cd31a330))
* **agents:** address P1/P2 codex findings on issue-283-feat-agent-platform-publish-and-resolve ([bbda013](https://github.com/mctlhq/mctl-api/commit/bbda013afbcd86177d0ed21e2a1e3d0a45893df0))
* **agents:** address P1/P2 codex findings on issue-283-feat-agent-platform-publish-and-resolve ([6f942bc](https://github.com/mctlhq/mctl-api/commit/6f942bc664e3883bede2d1b152d8fbb6eb85e146))
* **events:** never publish a partial outbox batch, and cover Relay.Run ([300bbc6](https://github.com/mctlhq/mctl-api/commit/300bbc6d15cb5e87de3294d115fa58ea1643d746))
* **events:** never publish a partial outbox batch, and cover Relay.Run ([4ffd3cf](https://github.com/mctlhq/mctl-api/commit/4ffd3cfd7c26b29fd7cfc6801c62f677a30bfbee))
* **oauth:** bound the echoed client fields and split the unnamed case ([ea2194b](https://github.com/mctlhq/mctl-api/commit/ea2194b434a5e8d2956ea6937fab782032feda32))
* **oauth:** move client-registration state out of client_name ([3a88f82](https://github.com/mctlhq/mctl-api/commit/3a88f82a0e132044f7fee26a9723ffaf2a4678b1))
* **oauth:** widen refresh rotation grace window and log the failing client ([#332](https://github.com/mctlhq/mctl-api/issues/332)) ([67036de](https://github.com/mctlhq/mctl-api/commit/67036dec99e1d868d6e66e85e1b8f5cbb0133aaa))
* **oauth:** widen refresh rotation grace window and name the client on a failed exchange ([67036de](https://github.com/mctlhq/mctl-api/commit/67036dec99e1d868d6e66e85e1b8f5cbb0133aaa))
* **oauth:** widen the refresh rotation grace window and name the client on a failed exchange ([da6192d](https://github.com/mctlhq/mctl-api/commit/da6192dee7a49593c3b0de5bf647345fd72a8c97))
* **workflows:** keep hostNodeName and templateRef in the trimmed node status ([0ca2d50](https://github.com/mctlhq/mctl-api/commit/0ca2d5014af4a369ecbc5a5fd5cbfc2c21839718))
* **workflows:** keep hostNodeName and templateRef in the trimmed node status ([10423a9](https://github.com/mctlhq/mctl-api/commit/10423a98f6b7c2c921c712f60439731a07a094f9))

## [4.49.0](https://github.com/mctlhq/mctl-api/compare/4.48.0...4.49.0) (2026-09-17)


### Features

* **events:** GitHub pull request webhook producer ([9e67ad8](https://github.com/mctlhq/mctl-api/commit/9e67ad8c27e9c299c9c01cd98a137dadc8bb80d7))
* **events:** GitHub pull request webhook producer ([19d1d22](https://github.com/mctlhq/mctl-api/commit/19d1d223088742b9b27f9ffb2dc917bf76b407db)), closes [#323](https://github.com/mctlhq/mctl-api/issues/323)


### Bug Fixes

* **events:** bind the cancel callback to its own connection; test splitCSV ([48813f4](https://github.com/mctlhq/mctl-api/commit/48813f479dc3a4b2e4d39f2e60037dc50429a4e2))
* **events:** bound best-effort audit, coalesce lease retries, document env ([d37b9dd](https://github.com/mctlhq/mctl-api/commit/d37b9dd55b2e80a6cbb02be35460ac0c063625df))
* **events:** bound relay database calls and Valkey bulk replies ([fd9f0ec](https://github.com/mctlhq/mctl-api/commit/fd9f0ec5ed13fbbd4515c6521f0054104181770b))
* **events:** context-aware Valkey client, safe truncation, hermetic metrics ([316cef4](https://github.com/mctlhq/mctl-api/commit/316cef491ef919dfd6a51b4848a7cd7dbabe625c))
* **events:** guard stale failure marks; document the GitHub webhook ([c85079c](https://github.com/mctlhq/mctl-api/commit/c85079c628170483938e5d45890195eb1a34a749))
* **events:** keep relay ownership during a batch and reject partial events ([d5c0c85](https://github.com/mctlhq/mctl-api/commit/d5c0c850e1008fb25ab9c94651745fff1f5ef4f6))
* **events:** single relay publisher across replicas, honest backoff and timeouts ([94ee4ac](https://github.com/mctlhq/mctl-api/commit/94ee4ac3789ea67b0be1794877c2f3d453058757))

## [4.48.0](https://github.com/mctlhq/mctl-api/compare/4.47.0...4.48.0) (2026-09-14)


### Features

* **lifecycle:** reject the deprecated ?id on the list path ([825c250](https://github.com/mctlhq/mctl-api/commit/825c250a64b24631cca6193f88b83c1749d15ae4))


### Bug Fixes

* **lifecycle:** reject an id that was supplied, whatever its value ([6332456](https://github.com/mctlhq/mctl-api/commit/63324568b23ee61a457990e3fdc5140336b4b28c))
* **lifecycle:** update the third test the rejection breaks ([114a250](https://github.com/mctlhq/mctl-api/commit/114a250bd7335d11f26e4efa8b42c0d09c467caa))

## [4.47.0](https://github.com/mctlhq/mctl-api/compare/4.46.0...4.47.0) (2026-09-14)


### Features

* **lifecycle:** add mctl_get_lifecycle_ownership ([c106492](https://github.com/mctlhq/mctl-api/commit/c106492ede05563b4dffca74b5c0c18cf598a923))
* **lifecycle:** add mctl_get_lifecycle_ownership ([1064b2c](https://github.com/mctlhq/mctl-api/commit/1064b2ccc406a2735e86d4d3a8b98f49160bdb00))


### Bug Fixes

* **lifecycle:** ask about the DevLoop id the record holds, not a guessed one ([2465ea4](https://github.com/mctlhq/mctl-api/commit/2465ea4680c1383919f7ee39a91b2a405b76a8b5))
* **lifecycle:** ask about the DevLoop, not about the owner's workflow ([5c81de2](https://github.com/mctlhq/mctl-api/commit/5c81de2f438a2a40f194e09c263c531aac1004ad))
* **lifecycle:** close the last four places an absence read as an answer ([0135005](https://github.com/mctlhq/mctl-api/commit/01350050bc83758e56979f08fc5a1020e7f6f9ac))
* **lifecycle:** stop the read surface fabricating answers it did not obtain ([e1f726a](https://github.com/mctlhq/mctl-api/commit/e1f726aaf07e92ea73d73d6214e7f495223ec517))

## [4.46.0](https://github.com/mctlhq/mctl-api/compare/4.45.0...4.46.0) (2026-09-13)


### Features

* **lifecycle:** derive read-side status and classify divergence ([8b04d4d](https://github.com/mctlhq/mctl-api/commit/8b04d4dfa4c3e807f19a64482b3524898f0519e3))
* **lifecycle:** derive read-side status and classify divergence ([0b352ac](https://github.com/mctlhq/mctl-api/commit/0b352ac4841fd1285087fed35a2cc43ef10ac852))
* **mcp:** accept .github in the mctl-agents service enums ([36f868c](https://github.com/mctlhq/mctl-api/commit/36f868c3a4fdd0f349b3baef33fdc7ad25ab2969))
* **mcp:** accept .github in the mctl-agents service enums ([35e2452](https://github.com/mctlhq/mctl-api/commit/35e24520e4dba942cca015ef6cc6556a03c3d71d))


### Bug Fixes

* **lifecycle:** base held on the takeover predicate, not the status ([bcb6c9a](https://github.com/mctlhq/mctl-api/commit/bcb6c9a3d6e55963189bcdafb62d438c65129faf))
* **lifecycle:** name the entity in the deprecation warning ([545f7d2](https://github.com/mctlhq/mctl-api/commit/545f7d2f25590d4d624e890bd20381e9d272b535))
* **lifecycle:** split the single-record read onto its own path ([f881ea3](https://github.com/mctlhq/mctl-api/commit/f881ea328520f4ad0f0aca05e17913bff43d38ee))
* **lifecycle:** split the single-record read onto its own path ([43da04f](https://github.com/mctlhq/mctl-api/commit/43da04f3ece3f0da47e7e3b394ade65f3dcc302e))

## [4.45.0](https://github.com/mctlhq/mctl-api/compare/4.44.0...4.45.0) (2026-09-12)


### Features

* **auth:** read GitHub credentials per use so a rotation is picked up ([d81c924](https://github.com/mctlhq/mctl-api/commit/d81c924d14a24d11a22a1929f389e3429352b751))
* **auth:** read GitHub credentials per use so a rotation is picked up ([6f7b96a](https://github.com/mctlhq/mctl-api/commit/6f7b96ad0418f5de6a24aa6a89783a75c05e854c))


### Bug Fixes

* **auth:** the token mount was unreadable, and the dispatch grant was unverified ([5fb50ea](https://github.com/mctlhq/mctl-api/commit/5fb50eaf012d1d210e31f71592559d42b1520c19)), closes [#307](https://github.com/mctlhq/mctl-api/issues/307)
* **gitops:** scrub the credential on every refresh, not only after clone ([26cec99](https://github.com/mctlhq/mctl-api/commit/26cec9911a848624f4e98b88bda880bdd5f53b77)), closes [#307](https://github.com/mctlhq/mctl-api/issues/307)
* **gitops:** scrub via defer, so no return path can skip it ([a665c31](https://github.com/mctlhq/mctl-api/commit/a665c312ffdbf8854ea083344f3d3e04e9b22b6a)), closes [#307](https://github.com/mctlhq/mctl-api/issues/307)
* **gitops:** stop the clone from writing the credential into .git/config ([325dfeb](https://github.com/mctlhq/mctl-api/commit/325dfeb0ddb926efa939db5a69adb35a76d3bfd6)), closes [#307](https://github.com/mctlhq/mctl-api/issues/307)
* **lint:** annotate two gosec false positives ([c4c47bb](https://github.com/mctlhq/mctl-api/commit/c4c47bbcac218fd332ce71e23b6b3a6d8688a19d)), closes [#307](https://github.com/mctlhq/mctl-api/issues/307)
* **lint:** two gosec findings in the new gitops test ([dcd00c4](https://github.com/mctlhq/mctl-api/commit/dcd00c4e631fac7d75883992f0073ac877b1c3f2)), closes [#307](https://github.com/mctlhq/mctl-api/issues/307)

## [4.44.0](https://github.com/mctlhq/mctl-api/compare/4.43.0...4.44.0) (2026-09-12)


### Features

* **lifecycle:** expose ownership over HTTP with an explicit auth boundary ([e7aee63](https://github.com/mctlhq/mctl-api/commit/e7aee6386a6b63aba521a22384cf3fa68e146934))
* **lifecycle:** ownership over HTTP with an explicit auth boundary ([18a61d0](https://github.com/mctlhq/mctl-api/commit/18a61d0bda5503eafb7a8fadcdfab0bb90a0e6a4))
* **mcp:** dispatch the portal server-auth apply without holding the token ([5c91490](https://github.com/mctlhq/mctl-api/commit/5c9149038f8f89764d2fc065cd47d7832e07c0c1))


### Bug Fixes

* **ghactions:** ref is a body field, not a path segment ([aa26d99](https://github.com/mctlhq/mctl-api/commit/aa26d995e5f28174c358d90ebd4bc34d9b653c5f))
* **lifecycle:** a retryable sentinel answered 500, and recovery had no route ([7a82acb](https://github.com/mctlhq/mctl-api/commit/7a82acbfa0eae432f311df0dcda79aedd7365cf1))
* **lifecycle:** expose dead and stuck separately in the read model ([43b8206](https://github.com/mctlhq/mctl-api/commit/43b820652234aa2733f45c4f4381f07c8bd3f839))
* **lifecycle:** remove a duplicate guard I added, and cover the list branch ([b95c69f](https://github.com/mctlhq/mctl-api/commit/b95c69f53f146c2122f3b7b626b5701cbcc4555b))
* **lifecycle:** the 500 leaked the store's error, and only recover checked its epoch ([ee01ba1](https://github.com/mctlhq/mctl-api/commit/ee01ba11777149073eb677ea16d7ecfb86df5993))
* **lifecycle:** the handoff dropped the incoming owner's correlation ([d4645e1](https://github.com/mctlhq/mctl-api/commit/d4645e1c68be5ea517d5553b025094f1195e4759))
* **lifecycle:** the list filter matches an owner TYPE, not an owner ([7b42e8b](https://github.com/mctlhq/mctl-api/commit/7b42e8b65d7ce049c1d531f5024ffd0fddbd499d))
* **lifecycle:** three P3s, and two of the guards needed driving directly ([9395810](https://github.com/mctlhq/mctl-api/commit/93958100fac0f568227d0eb9b6163f213639081c))

## [4.43.0](https://github.com/mctlhq/mctl-api/compare/4.42.0...4.43.0) (2026-09-12)


### Features

* **agents:** issue-300-portal-allowlist-apply-sh-has-no-check-m ([a95210f](https://github.com/mctlhq/mctl-api/commit/a95210fb97549eed43b05917a6e806f95d5f0ea4))
* **agents:** issue-300-portal-allowlist-apply-sh-has-no-check-m ([c13642a](https://github.com/mctlhq/mctl-api/commit/c13642a1b8bf7749ebbc045a5cd8307c133b0430))
* **lifecycle:** add the lifecycle ownership store ([f112c90](https://github.com/mctlhq/mctl-api/commit/f112c902e09c9df31b4c50839bcc4d9ead337da0))
* **portal:** expose every api tool on the aggregate, mctl's own checks decide ([31135f4](https://github.com/mctlhq/mctl-api/commit/31135f41cde71c101552f6b7b4da292323d5408c))


### Bug Fixes

* **lifecycle:** a retarget is the writer that gets under epoch + state ([45ea31c](https://github.com/mctlhq/mctl-api/commit/45ea31c3244f84503cfaa080d752b8bf63b6ebef))
* **lifecycle:** a successful finish reported failure on retry ([277842b](https://github.com/mctlhq/mctl-api/commit/277842b20752fa94f9428a17f1b9771280f8912b))
* **lifecycle:** fold the liveness decision into Recover's compare-and-set ([1ef4aca](https://github.com/mctlhq/mctl-api/commit/1ef4aca0c4e86be1bb90e60012766ba37ffc4302))
* **lifecycle:** freeze handoff liveness in RecordProgress too ([142f725](https://github.com/mctlhq/mctl-api/commit/142f725c4b9a4e90765b9ed40fcbb14c2c74647b))
* **lifecycle:** HandoffStart must not restart the handoff clock either ([58561b1](https://github.com/mctlhq/mctl-api/commit/58561b1faebc34ee839e27180dfdfaeeffc9514d))
* **lifecycle:** let the database compute the epoch, and make IsDead actionable ([5a61667](https://github.com/mctlhq/mctl-api/commit/5a6166773bb9ea5b9bb393f860b3cd2f171a5cfd))
* **lifecycle:** pin the state decision in Recover's CAS too ([a68a319](https://github.com/mctlhq/mctl-api/commit/a68a319b02f0e7a37f451672c19a27c5c36360a9))
* **lifecycle:** Recover was the last write that never asked if the race was its own ([d562aac](https://github.com/mctlhq/mctl-api/commit/d562aacb1e27b0678648abd57c8f9b6338ce56b3))
* **lifecycle:** the idempotency was decided on a read taken before the write ([1a28774](https://github.com/mctlhq/mctl-api/commit/1a28774bf1db71965c34726a640a780a456c24cc))
* **lifecycle:** the idempotent re-acquire was the one write with no CAS ([c6e9bed](https://github.com/mctlhq/mctl-api/commit/c6e9bede627797957a8b67459290aa1c1c2c6240))
* **lifecycle:** the last two writes get a predicate over the decision they make ([d942b07](https://github.com/mctlhq/mctl-api/commit/d942b071503fcaf2d1d45f5d9cd831f6291f049c))
* **lifecycle:** the re-acquire's sentinel was chosen for a smaller no-row set ([aa2c1cf](https://github.com/mctlhq/mctl-api/commit/aa2c1cfa0fda5c368b75581426e2f5ce796972be))
* **lifecycle:** the same argument, one condition short ([0480886](https://github.com/mctlhq/mctl-api/commit/0480886ec3c3ee24629dfa5f6a4db78e39e7e1b9))
* **lifecycle:** the same defect, one disjunct over ([aec086e](https://github.com/mctlhq/mctl-api/commit/aec086efd4a51b930af08c61359a69ee0e6f7456))
* **lifecycle:** the third no-row path classified the race but never asked if it was ours ([38a5fcf](https://github.com/mctlhq/mctl-api/commit/38a5fcf18a035e63294f8889fb5666d9ec6fa7b6))
* **lifecycle:** the three writes that guarded only the epoch now guard state ([ccc7895](https://github.com/mctlhq/mctl-api/commit/ccc789504a047bfe7553b95a761f85c202a6f130))
* **lifecycle:** two reads promoted into writes, and each other's writer ([0153bad](https://github.com/mctlhq/mctl-api/commit/0153bad6f2049adc4320674a4367181c5b9f1f76))
* **operations:** register seerrsense in the agents service enums ([4e7c152](https://github.com/mctlhq/mctl-api/commit/4e7c152944ec4904447c1f96242de7b78abae5a6))
* **operations:** register seerrsense in the agents service enums ([081265e](https://github.com/mctlhq/mctl-api/commit/081265e60d8565b6ef3edb24d2b36f10dea7f372))
* **portal:** correct the three places that still state the old rule ([334d31a](https://github.com/mctlhq/mctl-api/commit/334d31aed3fdb647cec4337ddd60d561d3fbfbc0))

## [4.42.0](https://github.com/mctlhq/mctl-api/compare/4.41.0...4.42.0) (2026-09-12)


### Features

* **agents:** issue-227-architecture-work-context-define-canonic ([55b3b43](https://github.com/mctlhq/mctl-api/commit/55b3b43f6d981e48d37a9fdacc034969afd28019))
* **agents:** issue-296-mctl-whoami-reports-the-internal-loopbac ([88da85b](https://github.com/mctlhq/mctl-api/commit/88da85bcfe3be5d2361b9731314dbd361cc46e4d))


### Bug Fixes

* **mcp:** recognise port-less IPv6 loopback literals in isLoopbackURL ([f0b4c07](https://github.com/mctlhq/mctl-api/commit/f0b4c07faa3943662ac8696cd0fb86d2496b99a9))
* **mcp:** stop mctl_whoami from reporting the internal loopback address ([5c42310](https://github.com/mctlhq/mctl-api/commit/5c42310300619f53da333ff071fd93bafed2a06f))
* **mcp:** treat a scheme-less SELF_URL as a host, not as a scheme ([a882ce8](https://github.com/mctlhq/mctl-api/commit/a882ce84cb1134c57b50b8910ef093cc753ae204))

## [4.41.0](https://github.com/mctlhq/mctl-api/compare/4.40.0...4.41.0) (2026-09-10)


### Features

* **agents:** issue-281-add-portfolio-to-the-devloop-service-enu ([5ba4347](https://github.com/mctlhq/mctl-api/commit/5ba43478ea37e7fac6d72dd63bd00381fc8d4a51))
* **agents:** issue-281-add-portfolio-to-the-devloop-service-enu ([ae061bc](https://github.com/mctlhq/mctl-api/commit/ae061bc34eba2ee34bb5385a5939ade68ff0f336))
* **mcp:** portal allowlist as data with a drift guard and an apply script ([e276647](https://github.com/mctlhq/mctl-api/commit/e27664709ffd550a59353887f60b0d546aa30459))
* **mcp:** portal allowlist as data with a drift guard and an apply script ([7d47c6d](https://github.com/mctlhq/mctl-api/commit/7d47c6dba5a4ccbbf70e47c87f9f61a0e558dcc3))


### Bug Fixes

* **scripts:** compare the allowlist against HEAD, validate its target, narrow the token claim ([082b64b](https://github.com/mctlhq/mctl-api/commit/082b64bf9d578bd0c89bcda8306078d33fb629e3))
* **scripts:** the apply refuses a file the guard test has not passed ([ed22206](https://github.com/mctlhq/mctl-api/commit/ed22206667897ae1e900daed090e53d4333c6a65))

## [4.40.0](https://github.com/mctlhq/mctl-api/compare/4.39.0...4.40.0) (2026-09-10)


### Features

* **agents:** issue-262-custom-domains-post-api-v1-domains-alway ([e81215b](https://github.com/mctlhq/mctl-api/commit/e81215bacf90debd7e803c2c923dbebf8fab80bd))
* **agents:** issue-268-custom-domains-5-non-blocking-review-fin ([eca288e](https://github.com/mctlhq/mctl-api/commit/eca288e9ed9888bf42c1e6d537ec154ff7e3f28a))
* **agents:** issue-270-custom-domains-7-non-blocking-review-fin ([b6dac55](https://github.com/mctlhq/mctl-api/commit/b6dac55526d220e31ba2017a031c20cd4571839a))
* **auth:** pre-registered public OAuth clients for counterparts that cannot re-register ([d080935](https://github.com/mctlhq/mctl-api/commit/d080935ac7e13776d75ea126a0e805ca7ed7c4c7))
* **auth:** pre-registered public OAuth clients for counterparts that cannot re-register ([2318e68](https://github.com/mctlhq/mctl-api/commit/2318e6806764c5e93810998c8382d7482f1f1f4a))
* **mcp:** modern MCP transport and a complete tool classification ([1f7a856](https://github.com/mctlhq/mctl-api/commit/1f7a856c09ee30c0e4655ecf2f8a998d05906979))
* **mcp:** modern MCP transport and a complete tool classification ([193b9cd](https://github.com/mctlhq/mctl-api/commit/193b9cd6a8606ae68442aaf6c6e7cd74c466f621))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-268-custom-domains-5-non-blocking-review-fin ([8167bdf](https://github.com/mctlhq/mctl-api/commit/8167bdf060ab6ed48b246464f6dd8872d4ec9098))
* **auth:** refuse a padded static client_id; separate the two validate rationales ([559851a](https://github.com/mctlhq/mctl-api/commit/559851a2c13198eec3980954ed80651eb5829dd4))
* **auth:** shape rules run at config validation; the collision test forces the collision ([bff1971](https://github.com/mctlhq/mctl-api/commit/bff197186af0f36445587a12ae885259fe4cbc32))
* **auth:** static clients trust only their own callbacks; validate the client list unconditionally ([0e6c9fe](https://github.com/mctlhq/mctl-api/commit/0e6c9fe899f8e955f5752525fbc9622e9b9238d9))
* **domains:** address claude-review P2/P3 findings on custom-domains registry ([b82f993](https://github.com/mctlhq/mctl-api/commit/b82f99374bc96adf1219e81b58cdca1383108537))
* **domains:** address second-round claude-review/agy findings ([fbedcf8](https://github.com/mctlhq/mctl-api/commit/fbedcf8ec362c2e21c5080e6c39b766e0d17cab2))
* **domains:** close 7 non-blocking review findings from [#269](https://github.com/mctlhq/mctl-api/issues/269) ([8197c53](https://github.com/mctlhq/mctl-api/commit/8197c532f785d77fcea2a5f47216e1fbabf40532))
* **domains:** close five non-blocking review findings on mctl-api[#264](https://github.com/mctlhq/mctl-api/issues/264) ([d1a50c9](https://github.com/mctlhq/mctl-api/commit/d1a50c91e6ee998a82a4d995755c64cc8a3f5dba))
* **domains:** close out remaining P3s on mctl-api[#264](https://github.com/mctlhq/mctl-api/issues/264) ([c51f616](https://github.com/mctlhq/mctl-api/commit/c51f616c9ceef3a82cc973da0de3c5be7ace0419))
* **domains:** correct TestDeleteDomain_NilExecutorSkipsCleanup status setup ([926436a](https://github.com/mctlhq/mctl-api/commit/926436aba0ca956b989c00d691ada15d671cb511))
* **domains:** fix legacy-row lockout from the P1 fix, gate teardown on status ([ac34d18](https://github.com/mctlhq/mctl-api/commit/ac34d1814c9857d7d60e2ec83aad95ec6174a9f8))
* **domains:** use EqualFold in Store.Create's conflict check ([71ec25b](https://github.com/mctlhq/mctl-api/commit/71ec25b23091e948bb7604f7afeab2fdd43f62e0))
* **domains:** validate service before Submit, fix case-sensitivity regression ([519c31c](https://github.com/mctlhq/mctl-api/commit/519c31c1c148036bd6a0e91484c1a2f44599addb))
* **mcp:** every tool declares both hints in source; the record is exact; stateless transport is tested ([6c6a6b3](https://github.com/mctlhq/mctl-api/commit/6c6a6b369922e87d213b05744eac9389b906e8ff))
* **mcp:** record and declare idempotentHint on mutating tools; envelope-based stateless test ([d31f754](https://github.com/mctlhq/mctl-api/commit/d31f75437873a468f5c0b26cb9a7fd0088d2b2d8))

## [4.39.0](https://github.com/mctlhq/mctl-api/compare/4.38.0...4.39.0) (2026-09-08)


### Features

* add auth bypass warning to deploy-service description ([de0678d](https://github.com/mctlhq/mctl-api/commit/de0678d05c999b6094d95d6702f9f4aad5d2c0c4))
* **mcp:** expose read-only dev-loop status as mctl_get_dev_loop ([50ebb9d](https://github.com/mctlhq/mctl-api/commit/50ebb9dbb9824d679ba7a1d00de461574545e3b1))
* **mcp:** expose read-only dev-loop status as mctl_get_dev_loop ([6107411](https://github.com/mctlhq/mctl-api/commit/6107411e0e525eac7e2135f67ae0fb5b08732f7b)), closes [#244](https://github.com/mctlhq/mctl-api/issues/244)
* **operations:** add auth bypass warning to deploy-service description ([fd09d42](https://github.com/mctlhq/mctl-api/commit/fd09d4211b21895a94ad6fce5054a84914c55aab))


### Bug Fixes

* **mcp:** address claude-review P3s on mctl_get_dev_loop ([b60ccab](https://github.com/mctlhq/mctl-api/commit/b60ccab42b36fad31c2201fc8c86fb5cc705e4f0))

## [4.38.0](https://github.com/mctlhq/mctl-api/compare/4.37.0...4.38.0) (2026-09-04)


### Features

* **agents:** issue-235-feat-mcp-mctl-agents-reconcile-and-appro ([48b97f9](https://github.com/mctlhq/mctl-api/commit/48b97f9b89298df3a68764c3871ee968eddfb00a))
* **agents:** issue-238-two-verified-gaps-from-agy-s-review-of-2 ([9ea3ee2](https://github.com/mctlhq/mctl-api/commit/9ea3ee2a94c4364909b8b57dd0b5885d6290ef26))
* **mcp:** add mctl_trigger_reconcile and mctl_trigger_approve tools ([04fec23](https://github.com/mctlhq/mctl-api/commit/04fec232f7923fde259809eb90ebbe667249905e))


### Bug Fixes

* **agents:** the dev-loop approver is a fact about the caller, not a body field ([33685a0](https://github.com/mctlhq/mctl-api/commit/33685a034c6864a478e794f87c344d018249891d))
* **api:** filter undeclared parameters after authentication, not before ([5c5156b](https://github.com/mctlhq/mctl-api/commit/5c5156b369a9bbf9d48da66b2be16a2908f09ee2))
* **api:** make IsService proof of authentication, and audit the denial ([0f974ae](https://github.com/mctlhq/mctl-api/commit/0f974aeb3faf53eee3db75e3782676799eddfbd6))
* **api:** stop forwarding undeclared parameters to Argo ([83d1c70](https://github.com/mctlhq/mctl-api/commit/83d1c7008707a5dd3b93d9ac31dae5123bb21981))
* **api:** stop forwarding undeclared parameters to Argo ([e3d57c7](https://github.com/mctlhq/mctl-api/commit/e3d57c70ef5ac3805eef3cddf11c450db78b160d))
* **api:** the approve operation's approver is the caller, not a body field ([912b691](https://github.com/mctlhq/mctl-api/commit/912b691ab3675acea6b78f46840ca1b57278c2f4))
* **api:** the approve operation's approver is the caller, not a body field ([069b53a](https://github.com/mctlhq/mctl-api/commit/069b53a499541a846ac7334c99fdbddfe41ff6c7))
* **release:** open release PRs with an App token, not GITHUB_TOKEN ([2eff0ff](https://github.com/mctlhq/mctl-api/commit/2eff0ffe1dcad22c1c3b8f6ec42f222228fc7acb))
* **release:** open release PRs with an App token, not GITHUB_TOKEN ([00fdf8d](https://github.com/mctlhq/mctl-api/commit/00fdf8d391bee1b2bed6e3bc12734279446328e9))

## [4.37.0](https://github.com/mctlhq/mctl-api/compare/4.36.0...4.37.0) (2026-09-02)


### Features

* **agents:** issue-228-feat-agents-expose-durable-devloop-appro ([c0f2f56](https://github.com/mctlhq/mctl-api/commit/c0f2f56091fcaa5d4b28f8b6529e1a4bb9d08ff3))
* **agents:** issue-228-feat-agents-expose-durable-devloop-appro ([3dee7e9](https://github.com/mctlhq/mctl-api/commit/3dee7e98bc8b56c0508dc426b434b3139d8bef28))

## [4.36.0](https://github.com/mctlhq/mctl-api/compare/4.35.0...4.36.0) (2026-09-01)


### Features

* **agents:** issue-198-pin-github-ssh-host-keys-in-gitops-reade ([b10792e](https://github.com/mctlhq/mctl-api/commit/b10792ecd05cbff08f9ad4734c85b2df01f5a2d0))
* **agents:** issue-199-go-1-26-6-toolchain-bump-dockerfile-dige ([9cf454e](https://github.com/mctlhq/mctl-api/commit/9cf454efae62e9086fcc4b1be6a43017042a1e92))
* **agents:** issue-212-repos-sync-proxy-sends-no-credentials-to ([84fb2e7](https://github.com/mctlhq/mctl-api/commit/84fb2e7f0c402ab4faf96566519aca6fa96f7ee0))
* **agents:** issue-212-repos-sync-proxy-sends-no-credentials-to ([1bd6674](https://github.com/mctlhq/mctl-api/commit/1bd66747faba1944a793e7af03f1b856d038fba0))
* **operations:** add the mctl-agents-reconcile operation ([20db091](https://github.com/mctlhq/mctl-api/commit/20db091172b9a9b2eb4dcf55ea8ef0e0e53d9dfb))


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-198-pin-github-ssh-host-keys-in-gitops-reade ([8af233d](https://github.com/mctlhq/mctl-api/commit/8af233d5f6f62838db30015f75782797d61ee16b))
* **agents:** address P1/P2 codex findings on issue-198-pin-github-ssh-host-keys-in-gitops-reade ([2d48279](https://github.com/mctlhq/mctl-api/commit/2d482797a2e128534dc8fbe4dc0064de0179b5cd))
* **agents:** address P1/P2 codex findings on issue-198-pin-github-ssh-host-keys-in-gitops-reade ([761dd5a](https://github.com/mctlhq/mctl-api/commit/761dd5a0b46f7b6cb4f4c311f3ff180f7475ba22))
* **agents:** issue-198-pin-github-ssh-host-keys-in-gitops-reade ([5555b94](https://github.com/mctlhq/mctl-api/commit/5555b946b0f9c5d0028cca1b836e68aabb529529))
* **deps:** bump golang.org/x/crypto to v0.55.0 for CVE-2026-56854 ([58aec9d](https://github.com/mctlhq/mctl-api/commit/58aec9de3f3373ef6fd872270600e547a8d3ab7a))
* **gitops:** check the known_hosts close error; clean localPath before deriving the sibling dir ([bf4cc58](https://github.com/mctlhq/mctl-api/commit/bf4cc58e460462cdc949464b64a9a4afc852a67a))
* **gitops:** materialize known_hosts with CreateTemp, dropping the trust apparatus ([cb8daed](https://github.com/mctlhq/mctl-api/commit/cb8daedaeabb8b695e41ddb86040edb5ffd07e2c))
* **gitops:** neutralise the global known_hosts and quote the SSH paths ([af36064](https://github.com/mctlhq/mctl-api/commit/af360647f8a0790d7349e1ea82c89931328c4270))
* **gitops:** redact the percent-encoded token too, not just the raw bytes ([908b957](https://github.com/mctlhq/mctl-api/commit/908b9572e599a97d724fb72d9dfd534433d97087))
* **gitops:** redact the returned output slice, not just the error text ([de19be4](https://github.com/mctlhq/mctl-api/commit/de19be472db562dea5dc0738e94f1d3c4b68a27a))
* **gitops:** redact the token from git's output as defence in depth ([0d8dad5](https://github.com/mctlhq/mctl-api/commit/0d8dad5636f590eaa482e4720df361dd102e43b8))
* **operations:** route mctl-agents-reconcile to the argo-workflows namespace ([6d4efca](https://github.com/mctlhq/mctl-api/commit/6d4efcabf3b545d94d64eb2f924901ed76721b47))

## [4.35.0](https://github.com/mctlhq/mctl-api/compare/4.34.0...4.35.0) (2026-08-29)


### Features

* **dev-loop:** report whether a DevLoop shepherds its own PR ([8922ede](https://github.com/mctlhq/mctl-api/commit/8922ede1c9253574e18234fe15e2ca24bf146299))


### Bug Fixes

* **dev-loop:** bound the shepherd query and unit-test the client ([979c89f](https://github.com/mctlhq/mctl-api/commit/979c89f0d20690663256d46ab409ed406e8e1a9a))

## [4.34.0](https://github.com/mctlhq/mctl-api/compare/4.33.1...4.34.0) (2026-08-29)


### Features

* **dev-loop:** describe endpoint for workflow liveness ([d6aca27](https://github.com/mctlhq/mctl-api/commit/d6aca27c4cb690c826494051a6e78acf14125e15))


### Bug Fixes

* **api:** issue-197-syncrepos-use-authenticated-user-ignore ([c819c38](https://github.com/mctlhq/mctl-api/commit/c819c38232fd29a51f32ab7306601f109766df55))
* **dev-loop:** move describe route out of the write rate-limit group ([2b9ec48](https://github.com/mctlhq/mctl-api/commit/2b9ec48ce4bf1626ba37725f8e202a283be86e61))

## [4.33.1](https://github.com/mctlhq/mctl-api/compare/4.33.0...4.33.1) (2026-08-29)


### Bug Fixes

* **dev-loop:** carry approver payload through the approve endpoint ([1da0497](https://github.com/mctlhq/mctl-api/commit/1da0497cf2e678540e7c8c00d7cc8bc717931b48))
* **dev-loop:** carry approver payload through the approve endpoint ([96cd32a](https://github.com/mctlhq/mctl-api/commit/96cd32ada14062d640473c3adc9140bec457583e)), closes [#209](https://github.com/mctlhq/mctl-api/issues/209)

## [4.33.0](https://github.com/mctlhq/mctl-api/compare/4.32.8...4.33.0) (2026-08-29)


### Features

* **operations:** add mctl-agents-approve operation ([f7ad4a9](https://github.com/mctlhq/mctl-api/commit/f7ad4a947c7d6faf1ef72560fe59dbedd2d934fa))


### Bug Fixes

* **api:** default mctl-agents-approve approver to the authenticated caller ([c49f931](https://github.com/mctlhq/mctl-api/commit/c49f931171be5ddff052453f32a097d0bd25215d))
* **operations:** route mctl-agents-approve to argo-workflows namespace ([c2be9a7](https://github.com/mctlhq/mctl-api/commit/c2be9a730031e3be6d193921830ae99b42f59918))

## [4.32.8](https://github.com/mctlhq/mctl-api/compare/4.32.7...4.32.8) (2026-08-28)


### Bug Fixes

* **agents:** address P1/P2 codex findings on issue-196-add-hastenantaccess-rbac-to-verifydomain ([7a10747](https://github.com/mctlhq/mctl-api/commit/7a107471ddb79c6135992c2c5b9126e77881cedd))
* **agents:** address P1/P2 codex findings on issue-196-add-hastenantaccess-rbac-to-verifydomain ([ef97f95](https://github.com/mctlhq/mctl-api/commit/ef97f9513345e1df641413e513cfd5d8b5e26a67))
* **api:** enforce RBAC on domain verify/delete endpoints ([5160703](https://github.com/mctlhq/mctl-api/commit/5160703a1123f98daacecf962c2a4b927610f2ce))
* **operations:** run add/remove-custom-domain in argo-workflows namespace ([9277405](https://github.com/mctlhq/mctl-api/commit/92774051b2fc1d57c5eab33aaa75aafaf45d0a89))

## [4.32.7](https://github.com/mctlhq/mctl-api/compare/4.32.6...4.32.7) (2026-08-19)


### Bug Fixes

* **api:** key rate limits by the trusted client IP, not a spoofable header ([e06061a](https://github.com/mctlhq/mctl-api/commit/e06061afc12023d6ca734c417a8b4ca3f410166b))
* **api:** key rate limits by the trusted client IP, not a spoofable header ([e777525](https://github.com/mctlhq/mctl-api/commit/e777525cc3e739420dcffca70bff431c6066de9f))

## [4.32.6](https://github.com/mctlhq/mctl-api/compare/4.32.5...4.32.6) (2026-08-16)


### Bug Fixes

* **audit:** drain oldest-first, bound each lookup, test the reconciler ([d514d43](https://github.com/mctlhq/mctl-api/commit/d514d43a1a09b039b2a6db90527659e0a0a1ba12))
* **audit:** keep the terminal guard at the top level of the UPDATE ([ea96cf2](https://github.com/mctlhq/mctl-api/commit/ea96cf2e069b8b589d2f0764fa0145d925696aec))
* **audit:** page the reconciler queue, scope UpdateStatus to one row, index it ([fa0a152](https://github.com/mctlhq/mctl-api/commit/fa0a1520ce8090bec88e9b00594071fb00e6e4e8))
* **audit:** record what actually happened, not just what was submitted ([525b528](https://github.com/mctlhq/mctl-api/commit/525b52839250877cf38eefd2aec9442f37348349))
* **audit:** record what actually happened, not just what was submitted ([f940638](https://github.com/mctlhq/mctl-api/commit/f9406386e4b8f5cf9c8151644ddea714677af433))
* **oauth:** bound access-token TTL and expire stale DCR registrations ([f3d635d](https://github.com/mctlhq/mctl-api/commit/f3d635df8e1470e815e872ec3e29f175be0cba67))
* **oauth:** bound access-token TTL and expire stale DCR registrations ([f9fa393](https://github.com/mctlhq/mctl-api/commit/f9fa39320cfbb86da11893cec1cded7bec21d66e))
* **tenant:** default internet egress to closed, and let MCP set it ([bf3a44f](https://github.com/mctlhq/mctl-api/commit/bf3a44f8926100a5d55ee40b5b249d25eb5a0c5a))
* **tenant:** default internet egress to closed, and let MCP set it ([6cc17bb](https://github.com/mctlhq/mctl-api/commit/6cc17bb6dfb20a9b78e5267a9fbc2711d97a19ba))
* **whoami:** stop hiding the admins namespace ([6784cce](https://github.com/mctlhq/mctl-api/commit/6784cce5177660dbd57ba0240dba8c12a20ce00a))
* **whoami:** stop hiding the admins namespace ([3a1832b](https://github.com/mctlhq/mctl-api/commit/3a1832b78a47478901d960cf253aa439ffcd5718))

## [4.32.5](https://github.com/mctlhq/mctl-api/compare/4.32.4...4.32.5) (2026-08-16)


### Bug Fixes

* **oauth:** bound client_name on the registration success log too ([ca41c90](https://github.com/mctlhq/mctl-api/commit/ca41c903b996efd0be0c53692d4991ff7a1befcc))
* **oauth:** bound the DCR client registry and raise the register limit ([bc0c066](https://github.com/mctlhq/mctl-api/commit/bc0c066d68db0db8f2cbd919e82959f2bfefe672))
* **oauth:** bound the DCR client registry and raise the register limit ([217e225](https://github.com/mctlhq/mctl-api/commit/217e225c7210e454eaade4ccd0b5725bf229f343))
* **oauth:** do not answer 200 to a revocation that never happened ([82d75fd](https://github.com/mctlhq/mctl-api/commit/82d75fd1279fb9a7d74902ceee8b4bea2cdc34bf))
* **oauth:** harden registration body, truncation and cache headers ([7439573](https://github.com/mctlhq/mctl-api/commit/74395737f02821a98536e2087675e6abb85697a3))
* **oauth:** name the rejected redirect_uri on failed registration ([6a7f7bc](https://github.com/mctlhq/mctl-api/commit/6a7f7bca32697ba86966091bd717d066789e5b76))
* **oauth:** name the rejected redirect_uri on failed registration ([f5e1437](https://github.com/mctlhq/mctl-api/commit/f5e14377ae7c488f5aca134c53eefb0b355d167a))
* **oauth:** reject a revocation request that carries no token ([2ef473e](https://github.com/mctlhq/mctl-api/commit/2ef473e282a3b62ca9c97ded0ab59ae0675735f8))

## [4.32.4](https://github.com/mctlhq/mctl-api/compare/4.32.3...4.32.4) (2026-08-15)


### Bug Fixes

* **api:** drive shutdown from one root signal context ([7af8e96](https://github.com/mctlhq/mctl-api/commit/7af8e966c118b76db49b53542549a4842379593c)), closes [#166](https://github.com/mctlhq/mctl-api/issues/166)
* **api:** release the signal handler without defer, and check ctx before the wait ([aba2708](https://github.com/mctlhq/mctl-api/commit/aba2708f2a3fafed448aa9299aad67097b0c06e2)), closes [#166](https://github.com/mctlhq/mctl-api/issues/166)
* **api:** retry optional store init instead of giving up on the first try ([839b3cc](https://github.com/mctlhq/mctl-api/commit/839b3ccc0b309e26b620d521ba2eefdc9b1af7e7))
* **api:** retry optional store init instead of giving up on the first try ([5affa40](https://github.com/mctlhq/mctl-api/commit/5affa405aa5e9940f5cc79f783b732f1da0420fa)), closes [#166](https://github.com/mctlhq/mctl-api/issues/166)
* **api:** share one init budget across stores and honour SIGTERM ([bb729f4](https://github.com/mctlhq/mctl-api/commit/bb729f405c68c8a4e9f15e3dda1bd86cdb349ffb)), closes [#166](https://github.com/mctlhq/mctl-api/issues/166)

## [4.32.3](https://github.com/mctlhq/mctl-api/compare/4.32.2...4.32.3) (2026-08-15)


### Bug Fixes

* **api:** omit DSN from TLS parse errors ([ac52260](https://github.com/mctlhq/mctl-api/commit/ac52260428d9deaedc65abcdb3adc5e68ff8d876))
* **api:** require CNPG TLS and record audit IP/UA ([97bbb69](https://github.com/mctlhq/mctl-api/commit/97bbb695b5c2ac0573073c504cabbd2798979e65))
* **api:** require CNPG TLS and record audit IP/UA ([c6f33fe](https://github.com/mctlhq/mctl-api/commit/c6f33feb49a7a97c360e2eb45f0affa27550a4bb))
* **api:** take rightmost XFF hop and refuse TLS parse fallback ([0ee216d](https://github.com/mctlhq/mctl-api/commit/0ee216d0053aa00b8093ae56a5136f8a3ecf4cd7))

## [4.32.2](https://github.com/mctlhq/mctl-api/compare/4.32.1...4.32.2) (2026-08-14)


### Bug Fixes

* **api:** close SOC F12-F14 readiness, metrics, OAuth hardening ([98c0f6e](https://github.com/mctlhq/mctl-api/commit/98c0f6e87ced928972c77fdd23dd4945fd283b9d))
* **api:** close SOC F12-F14 readiness, metrics, OAuth hardening ([8422446](https://github.com/mctlhq/mctl-api/commit/84224462610ecb5bd10b5a8e800a435944be5fdc))
* **api:** isolate readyz probes and hide error details ([4d88a7a](https://github.com/mctlhq/mctl-api/commit/4d88a7a970152413059aee89fa5ebad754997851))

## [4.32.1](https://github.com/mctlhq/mctl-api/compare/4.32.0...4.32.1) (2026-08-14)


### Bug Fixes

* **oauth:** accept loopback redirect URIs per RFC 8252 §7.3 ([1ea3f85](https://github.com/mctlhq/mctl-api/commit/1ea3f8523af6e82704381684682a6683562cd998))
* **oauth:** accept loopback redirect URIs per RFC 8252 §7.3 ([e7f0786](https://github.com/mctlhq/mctl-api/commit/e7f0786d48f8d97ecb70227489dc403cd484cf31))
* **oauth:** compare loopback host case-insensitively ([bd22918](https://github.com/mctlhq/mctl-api/commit/bd229181cfd9168d683b15dfe86dc42cb90de711))
* **oauth:** reject userinfo and backslash in loopback redirects ([6cbb888](https://github.com/mctlhq/mctl-api/commit/6cbb888591cabe904a47cde3814bf5bcfd94e19d))
* **oauth:** scope registered redirect URIs to the client that registered them ([f24b29d](https://github.com/mctlhq/mctl-api/commit/f24b29d6e534de8f66d5d7216dd91cee2989f7c8))
* **oauth:** validate redirect_uri before any error can redirect to it ([04c5aa8](https://github.com/mctlhq/mctl-api/commit/04c5aa8b4efb5b9fca588cf1f86fc24af745c3c6))

## [4.32.0](https://github.com/mctlhq/mctl-api/compare/4.31.0...4.32.0) (2026-08-14)


### Features

* **mcp:** add MCP Prompts and Resources support ([327c8cd](https://github.com/mctlhq/mctl-api/commit/327c8cd29b0b7948e459647eed3747433cb60540))
* **mcp:** add MCP Prompts and Resources support ([54ebdc3](https://github.com/mctlhq/mctl-api/commit/54ebdc35aa942285c334ac6c6d5ea6636f4be295))


### Bug Fixes

* authenticate the custom-domains proxy to Backstage ([d2428b4](https://github.com/mctlhq/mctl-api/commit/d2428b4bbd06d1463b2de4de78a88a44b5f14769))
* authenticate the custom-domains proxy to Backstage ([b1375f7](https://github.com/mctlhq/mctl-api/commit/b1375f7ceb5fc19132338bfd4de51275c79ff01b))
* **lint:** index the operations catalog range instead of copying ([2180ff2](https://github.com/mctlhq/mctl-api/commit/2180ff244ffdf66f34f72ec25114680527f6bc49))
* **lint:** index the operations catalog range instead of copying ([7e41356](https://github.com/mctlhq/mctl-api/commit/7e413564427d972b641f96eead9efa253352a1c5))

## [4.31.0](https://github.com/mctlhq/mctl-api/compare/4.30.0...4.31.0) (2026-08-07)


### Features

* **docs:** add context7.json configuration for AI search indexer ([a61ccd1](https://github.com/mctlhq/mctl-api/commit/a61ccd113e2d6bf27cba012a0b37bcc3323c65ec))
* **docs:** add context7.json configuration for AI search indexer ([7a36366](https://github.com/mctlhq/mctl-api/commit/7a36366e0c9bcc9c36385eac3c8def406ce0d3e7))

## [4.30.0](https://github.com/mctlhq/mctl-api/compare/4.29.1...4.30.0) (2026-08-07)


### Features

* **api:** add POST /api/v1/workflows/events/argo-complete webhook endpoint ([776f16d](https://github.com/mctlhq/mctl-api/commit/776f16de799df503f3be5b93b0459aefacfbf36f))
* **api:** add POST /api/v1/workflows/events/argo-complete webhook endpoint ([7d33973](https://github.com/mctlhq/mctl-api/commit/7d339732046614ecf000d4013d49b1c43b0a9170))

## [4.29.1](https://github.com/mctlhq/mctl-api/compare/4.29.0...4.29.1) (2026-08-06)


### Bug Fixes

* add mctl-academy to implement/shepherd service enum ([cfe4366](https://github.com/mctlhq/mctl-api/commit/cfe43662b9de11bb09b802faeb260a31ceb331da))
* add mctl-academy to implement/shepherd service enum ([4a5186f](https://github.com/mctlhq/mctl-api/commit/4a5186f2e6c29391a8b8669b08fd0a9fc54b319d))
* reject image_repository that already carries a tag or digest ([c41464a](https://github.com/mctlhq/mctl-api/commit/c41464a65ecb1d583914ad5fe1fbd1319db300ce))
* reject image_repository that already carries a tag or digest ([5b4ce12](https://github.com/mctlhq/mctl-api/commit/5b4ce12889444e35ae3f1af5f081f654bce2bdcc))

## [4.29.0](https://github.com/mctlhq/mctl-api/compare/4.28.1...4.29.0) (2026-08-05)


### Features

* **mcp:** add mctl_create_agent and mctl_publish_agent_version tools ([84db5f1](https://github.com/mctlhq/mctl-api/commit/84db5f125648bb1576f9d11ec228e5415a03545a))
* **mcp:** add mctl_create_agent and mctl_publish_agent_version tools ([89ada4a](https://github.com/mctlhq/mctl-api/commit/89ada4a7af620cd5b27e30cb9d6508014bcec7d9))

## [4.28.1](https://github.com/mctlhq/mctl-api/compare/4.28.0...4.28.1) (2026-08-05)


### Bug Fixes

* add mctl-telegram/mctl-design/mctl-pairdesk to implement/shepherd service enum ([2aac485](https://github.com/mctlhq/mctl-api/commit/2aac485e9aa9e0ea90d5b5e0ea85cbb6b9e20053))
* add mctl-telegram/mctl-design/mctl-pairdesk to implement/shepherd service enum ([abcd2eb](https://github.com/mctlhq/mctl-api/commit/abcd2eb9f56d6998119ec6ee2c0b6342b69ad359))

## [4.28.0](https://github.com/mctlhq/mctl-api/compare/4.27.0...4.28.0) (2026-08-05)


### Features

* **agent-registry:** add agent_executions durable audit trail (phase 4) ([85ab9ea](https://github.com/mctlhq/mctl-api/commit/85ab9ea6b90a8d3bbdc1ce2b7774c77d8bf03ab3))
* **agent-registry:** add agent_executions durable audit trail (phase 4) ([b8c3fd0](https://github.com/mctlhq/mctl-api/commit/b8c3fd0440ff8651190c91f792fa3eeb82147d8c))
* **agents:** agent registry — versions, releases, promote/rollback ([157476e](https://github.com/mctlhq/mctl-api/commit/157476ee80fa8241c40482c27eb1487362acd3ee))
* **agents:** agent registry — versions, releases, promote/rollback ([933cc05](https://github.com/mctlhq/mctl-api/commit/933cc052e230e09f0044831c8470502fe0636ffd))
* **mcp:** wire mctl_trigger_issue use_temporal flag (phase 4) ([162f8fc](https://github.com/mctlhq/mctl-api/commit/162f8fc5e71a75dd35146a33b1b19a85b6fbc191))
* **mcp:** wire mctl_trigger_issue use_temporal flag (phase 4) ([5a19538](https://github.com/mctlhq/mctl-api/commit/5a1953805e016b1e02b7abfa5276044484f2eaaa))


### Bug Fixes

* **agents:** make promote/rollback transactional, add handler tests ([d5f2ef2](https://github.com/mctlhq/mctl-api/commit/d5f2ef2a24375410ff1c99243f3cb767deea2263))
* idempotent execution records, environment validation (PR [#128](https://github.com/mctlhq/mctl-api/issues/128) review) ([19c8dbf](https://github.com/mctlhq/mctl-api/commit/19c8dbf056be0c0e409a5a88784bcc9f0e9109eb))
* rate-limit dev-loop writes, real auth test coverage, proper error mapping (PR [#129](https://github.com/mctlhq/mctl-api/issues/129) review) ([6b41901](https://github.com/mctlhq/mctl-api/commit/6b41901a5707bd4a01a7d59946c8064130abdf6d))
* suppress gosec G101 false positive on DevLoopWorkflowType ([3322e03](https://github.com/mctlhq/mctl-api/commit/3322e039b838a80ff773df00ac7e46a46b9845d1))
* validate phase, cap oversized limit, add target_repo (PR [#128](https://github.com/mctlhq/mctl-api/issues/128) review) ([903da01](https://github.com/mctlhq/mctl-api/commit/903da013ac1b0bbdbc2e4b1b4044a00c526e2319))

## [4.27.0](https://github.com/mctlhq/mctl-api/compare/4.26.0...4.27.0) (2026-08-01)


### Features

* **logs:** add mctl_get_workflow_logs for Argo step logs ([80d7c5a](https://github.com/mctlhq/mctl-api/commit/80d7c5ae5dbc786fa78e13b2e3258a52cdc54865))
* **vault:** authenticate to Vault with the pod ServiceAccount ([ed72aea](https://github.com/mctlhq/mctl-api/commit/ed72aea7fe269292dc9e6329d012ddcef0d96c61))
* **vault:** authenticate to Vault with the pod ServiceAccount ([24ecc64](https://github.com/mctlhq/mctl-api/commit/24ecc6410ea1dfcf6ffbb7feeebafec5606f3990))


### Bug Fixes

* **lint:** satisfy golangci-lint (errcheck, gosec) on log archive tests ([de9eb86](https://github.com/mctlhq/mctl-api/commit/de9eb869f1de93f9b34a966d992c5dd9d046358d))
* **lint:** silence two gosec false positives with rationale ([db8aad1](https://github.com/mctlhq/mctl-api/commit/db8aad1de2af0b6f33c5507617a2d7a2ce8c7267))
* **logs:** address Codex review findings on workflow log archive ([234dbf7](https://github.com/mctlhq/mctl-api/commit/234dbf75040d5eca2de2096e0d90d12a91d75675))
* **vault:** decouple login from caller context, back off after fallback, fix hardExpiry for non-expiring tokens ([6063d51](https://github.com/mctlhq/mctl-api/commit/6063d51ac358e65250ef5d28f0a758ce4f41c78c))
* **workflows:** distinguish not-found from cluster errors in GetWorkflow ([8c55ec7](https://github.com/mctlhq/mctl-api/commit/8c55ec786ff95cb06fa010254946d0812c7b9c23))
* **workflows:** distinguish not-found from cluster errors in GetWorkflow ([3f7b0ac](https://github.com/mctlhq/mctl-api/commit/3f7b0ac400432b7c2c69852518a14007fdd73373))
* **workflows:** fall back to live k8s lookup for cron-driven runs ([37933a4](https://github.com/mctlhq/mctl-api/commit/37933a4df096c89fb2d9b3ccd06982c97a8267a8))
* **workflows:** fall back to live k8s lookup for cron-driven runs ([b4ef61e](https://github.com/mctlhq/mctl-api/commit/b4ef61e4c8d7227942c2cbc4a2e0ff6b7a3f9c34))

## [4.26.0](https://github.com/mctlhq/mctl-api/compare/4.25.0...4.26.0) (2026-07-30)


### Features

* **oauth:** add RFC 9728 Protected Resource Metadata discovery ([b90a03c](https://github.com/mctlhq/mctl-api/commit/b90a03c4ee285c9f3dae0522ddc7c35bf0e62e1f))
* **oauth:** add RFC 9728 Protected Resource Metadata discovery ([15235f2](https://github.com/mctlhq/mctl-api/commit/15235f22760eb507ce5c377ce661deef0ed1738a))


### Bug Fixes

* identify the correct resource in the root PRM document ([1194cfd](https://github.com/mctlhq/mctl-api/commit/1194cfddc37ca3bc1a66102c8efaf270ae52adcc))

## [4.25.0](https://github.com/mctlhq/mctl-api/compare/4.24.2...4.25.0) (2026-07-30)


### Features

* add health_check_path param to deploy-service operation ([1e6543b](https://github.com/mctlhq/mctl-api/commit/1e6543b1c9aeba06318fc7ec4a9783a9f2ccf4b3))


### Bug Fixes

* address review findings on grace-window locking, errors, and CI isolation ([a4d0b16](https://github.com/mctlhq/mctl-api/commit/a4d0b16366347b0d2a0c5e61e54d1b652dc75549))
* **oauth:** recover refresh-token rotation races instead of failing them ([86795a8](https://github.com/mctlhq/mctl-api/commit/86795a8b1d7850cc28db468af8f192c1cf9e7281))
* **oauth:** recover refresh-token rotation races instead of failing them ([ed2b66c](https://github.com/mctlhq/mctl-api/commit/ed2b66c158eab0804a5663d44734c23354b750ae))
* silence gosec false positive on the rotation domain-separation constant ([1304204](https://github.com/mctlhq/mctl-api/commit/1304204bf41a3163ac5acdaec24e8c277b54ba9d))

## [4.24.2](https://github.com/mctlhq/mctl-api/compare/4.24.1...4.24.2) (2026-07-29)


### Bug Fixes

* remove implementer force retries from API ([53e17bc](https://github.com/mctlhq/mctl-api/commit/53e17bcde69ca2208183df4fc1c4723b88bc821f))
* remove implementer force retries from API ([b8b675b](https://github.com/mctlhq/mctl-api/commit/b8b675bc0a785db58ca175956e849545b31a61ef))

## [4.24.1](https://github.com/mctlhq/mctl-api/compare/4.24.0...4.24.1) (2026-07-25)


### Bug Fixes

* **mcp:** expose dockerfile_path, image_tag, secret_env_vars, skip_health_check on mctl_deploy_service ([ba77205](https://github.com/mctlhq/mctl-api/commit/ba7720510c731fc47b14fbf970f005ffff059213))
* **mcp:** expose dockerfile_path, image_tag, secret_env_vars, skip_health_check on mctl_deploy_service ([6cc2f42](https://github.com/mctlhq/mctl-api/commit/6cc2f428ba983ae1114c64f2209572af0c6177bf))

## [4.24.0](https://github.com/mctlhq/mctl-api/compare/4.23.1...4.24.0) (2026-07-23)


### Features

* **alerts:** fingerprint-based dedup for incident creation ([12d9bd9](https://github.com/mctlhq/mctl-api/commit/12d9bd9a599c8f50c935531f6268a699f9908d4d))
* **alerts:** fingerprint-based dedup for incident creation ([898d6af](https://github.com/mctlhq/mctl-api/commit/898d6af4c2b1792a56f5e1022b0b30c0cf8aa2dd))


### Bug Fixes

* **alerts:** ignore caller-supplied occurrence_count, fix evidence on dedup hit ([0f648de](https://github.com/mctlhq/mctl-api/commit/0f648deb32c3c46e3e08bb6af63a520ead53eaab))
* **alerts:** reject cross-tenant id collisions instead of leaking the row ([007d813](https://github.com/mctlhq/mctl-api/commit/007d81384777ad8765ba5598e13f3cd153ee8b63))
* **alerts:** scope fingerprint dedup by tenant, handle id-retry ([34b2961](https://github.com/mctlhq/mctl-api/commit/34b2961ba57fa8c7036da3f61849f1204948be63))
* **ci:** preserve zero diff-line count in Claude review ([#103](https://github.com/mctlhq/mctl-api/issues/103)) ([83d71e0](https://github.com/mctlhq/mctl-api/commit/83d71e0b0f2107e39461270a3fa11238af0c3e80))

## [4.23.1](https://github.com/mctlhq/mctl-api/compare/4.23.0...4.23.1) (2026-07-12)


### Bug Fixes

* **api:** explicitly empty tenant allowlist now denies all skill enables ([5f6ec5c](https://github.com/mctlhq/mctl-api/commit/5f6ec5c9dcc7518603251c402fc3344e2aca4a6a))
* **api:** explicitly empty tenant allowlist now denies all skill enables ([c2d9e69](https://github.com/mctlhq/mctl-api/commit/c2d9e692c2f76f05206fec9d54cfda238482f139))

## [4.23.0](https://github.com/mctlhq/mctl-api/compare/4.22.0...4.23.0) (2026-07-11)


### Features

* add MCP trigger for mctl-agents incident responder ([0ba2259](https://github.com/mctlhq/mctl-api/commit/0ba2259a3cd1ffdcdc66f532832ec16faa552b8d))
* add MCP trigger for mctl-agents incident responder ([61e6d92](https://github.com/mctlhq/mctl-api/commit/61e6d92714d3b98ced3feaec743bccefc0cbf34f))

## [4.22.0](https://github.com/mctlhq/mctl-api/compare/4.21.2...4.22.0) (2026-07-10)


### Features

* add platform skill registry API ([994482a](https://github.com/mctlhq/mctl-api/commit/994482a341333a9e0399ab4247ccf0af483caf9a))
* add platform skill registry API ([870b81e](https://github.com/mctlhq/mctl-api/commit/870b81ef54551e9ec7bd85eb1d3b3f51cc4c60f7))
* **mcp:** expose platform skills as MCP prompt ([28838cb](https://github.com/mctlhq/mctl-api/commit/28838cbe9c3c026699fa96ccad91f4960e563301))
* **mcp:** expose platform skills as MCP prompt ([e20a03d](https://github.com/mctlhq/mctl-api/commit/e20a03db4e6531031b9a16965caa58ec4fe72852))


### Bug Fixes

* address rangeValCopy lint and dead-code review nits ([9e8645a](https://github.com/mctlhq/mctl-api/commit/9e8645a2f16da3706e0500ac746b2d19dc864ecb))
* **ci:** detect claude-review SDK failure the outcome field misses ([6ba48a0](https://github.com/mctlhq/mctl-api/commit/6ba48a00bc1487f50efa4540d94b5bdf7e72211c))
* **ci:** detect claude-review SDK failure the outcome field misses ([7abd32c](https://github.com/mctlhq/mctl-api/commit/7abd32c5ed377efa20ad73d29839f9b7a401fa5a))
* close platform skill review-gate findings ([a436aa7](https://github.com/mctlhq/mctl-api/commit/a436aa77b7563713d1996cdb2477eafa57e2047e))

## [4.21.2](https://github.com/mctlhq/mctl-api/compare/4.21.1...4.21.2) (2026-07-07)


### Bug Fixes

* bump Docker builder image to golang:1.26-alpine ([07b2343](https://github.com/mctlhq/mctl-api/commit/07b23433b4c0c7cd4c3627bfef6834d899601682))
* bump Docker builder image to golang:1.26-alpine ([d4ee340](https://github.com/mctlhq/mctl-api/commit/d4ee340b458c309587e2afb156764475a53eb078))

## [4.21.1](https://github.com/mctlhq/mctl-api/compare/4.21.0...4.21.1) (2026-07-07)


### Bug Fixes

* **gitops:** reset diverged local cache instead of failing ff-only pull ([e69bde3](https://github.com/mctlhq/mctl-api/commit/e69bde3e176b1815914fe3c8747303398777518d))
* **gitops:** reset diverged local cache instead of failing ff-only pull ([1c5e0e3](https://github.com/mctlhq/mctl-api/commit/1c5e0e36c20a6323400d8eb961ea754255bb76c6))

## [4.21.0](https://github.com/mctlhq/mctl-api/compare/4.20.0...4.21.0) (2026-07-02)


### Features

* **mcp:** mctl_create_preview — build from branch support ([550b4ad](https://github.com/mctlhq/mctl-api/commit/550b4ad325c14a7cdd333d18aeedbfaf4d49fbcd))


### Bug Fixes

* **mcp:** add entropy to preview tags and pattern-validate branch inputs ([0f12fc6](https://github.com/mctlhq/mctl-api/commit/0f12fc6ecd8e080c2adc25f61367958bddb141c9))
* **mcp:** validate preview-deploy build-from-branch inputs server-side ([e43ae9c](https://github.com/mctlhq/mctl-api/commit/e43ae9cd10cab42316fb8a9b633523673973e490))

## [4.20.0](https://github.com/mctlhq/mctl-api/compare/4.19.0...4.20.0) (2026-05-30)


### Features

* **ci:** migrate to centralized build via release-please and mctl-gitops release-deploy ([200f0f7](https://github.com/mctlhq/mctl-api/commit/200f0f7811daca165944e9b9d350b33f0b10dce4))
* **ci:** migrate to centralized build via release-please and mctl-gitops release-deploy ([b497201](https://github.com/mctlhq/mctl-api/commit/b497201ce4c3d74c70c857e39babfc1fcb0dfee8))
