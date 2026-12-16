# Tickets by status

Generated from the ticket files in this directory, which are the source of truth.
Regenerate after any status change rather than editing by hand.
`.gitattributes` marks this file `merge=ours`, which needs a one-time
`git config merge.ours.driver true` per clone.

**153 tickets** — 10 in progress · 27 open · 116 closed

## In progress (10)

| Ticket | P | Type | Title | Tags |
|---|---|---|---|---|
| [`con-6f42`](task-complete-the-agreed-sccm-extension-scope-con-6f42.md) | 1 | task | Complete the agreed SCCM extension scope | sccm, completion, planning, review |
| [`ope-60fe`](task-publish-configmanbearpig-2-0-and-openhound-collector-common-to-py-ope-60fe.md) | 1 | task | Publish ConfigManBearPig 2.0 and openhound-collector-common to PyPI | publishing, packaging, sccm |
| [`Ope-emhc`](feature-implement-enable-bad-opsec-gating-Ope-emhc.md) | 1 | feature | Implement --enable-bad-opsec Gating | sccm, opsec |
| [`Ope-liu7`](feature-system-management-container-abuse-Ope-liu7.md) | 1 | feature | System Management Container Abuse | sccm, ldap, acl, takeover |
| [`Ope-rhzx`](feature-individual-permissions-port-from-powershell-Ope-rhzx.md) | 1 | feature | Individual Permissions (Port from PowerShell) | sccm, adminservice, rbac, permissions |
| [`con-2ca2`](bugfix-safe-silently-swallows-binderexception-turning-transform-bugs-int-con-2ca2.md) | 2 | bug | _safe silently swallows BinderException, turning transform bugs into no-ops | preproc, diagnostics, transforms, testing |
| [`con-68c2`](task-standardize-test-filenames-on-test-py-pin-the-glob-retire-docs-si-con-68c2.md) | 2 | task | Standardize test filenames on *_test.py, pin the glob, retire docs-site scaffolding -type chore -priority 2 -tags tests,cleanup,naming,docs -descri... | — |
| [`con-907c`](task-rebaseline-fixture-expected-values-on-the-full-lab-add-host-level-con-907c.md) | 2 | task | Rebaseline fixture expected values on the full lab + add host-level SEC assertions | testing, integration, fixtures, lab |
| [`ope-1f0f`](task-code-quality-pass-conditional-logging-exception-handling-variable-ope-1f0f.md) | 2 | task | Code-Quality Pass: Conditional Logging, Exception Handling, Variable Scope, Linting & Cleanup -type chore -priority 2 -assignee Mayyhem -tags sccm,... | — |
| [`ope-00df`](task-add-no-diagnostics-log-no-collect-log-to-suppress-on-disk-logs-in-ope-00df.md) | 3 | task | Add --no-diagnostics-log / --no-collect-log to suppress on-disk logs individually | — |

## Open (27)

| Ticket | P | Type | Title | Tags |
|---|---|---|---|---|
| [`Ope-0t3h`](feature-client-push-installation-issues-cred-1-elevate-1-Ope-0t3h.md) | 1 | feature | Client Push Installation Issues (CRED-1 / ELEVATE-1) | sccm, cred-1, elevate-1, client-push, credentials |
| [`Ope-o6bh`](feature-dhcp-collection-and-pxe-credential-theft-chain-cred-1-Ope-o6bh.md) | 1 | feature | DHCP Collection and PXE Credential Theft Chain (CRED-1) | sccm, dhcp, pxe, cred-1, credentials |
| [`Ope-t7kv`](feature-cred-2-machine-account-registration-and-policy-decryption-http-Ope-t7kv.md) | 1 | feature | CRED-2: Machine Account Registration and Policy Decryption (HTTP) | sccm, cred-2, http, credentials |
| [`Ope-txs0`](feature-search-other-discovered-domains-via-ldap-Ope-txs0.md) | 1 | feature | Search Other Discovered Domains via LDAP | sccm, ldap, multi-domain |
| [`Ope-zaja`](feature-relay-to-management-point-Ope-zaja.md) | 1 | feature | Relay to Management Point | sccm, http, relay, takeover |
| [`con-0289`](bugfix-integration-fixtures-cannot-be-gated-on-possible-edges-so-low-pri-con-0289.md) | 2 | bug | Integration fixtures cannot be gated on possible-edges, so low-priv + --disable-possible-edges reports 4 false failures | sccm, integration, fixtures, possible-edges |
| [`con-0394`](task-positively-identify-a-secondary-site-or-site-server-as-a-plain-do-con-0394.md) | 2 | task | Positively identify a secondary site or site server as a plain domain user | sccm, lowpriv, secondary, discovery |
| [`con-7b9e`](bugfix-fix-system-management-acl-full-control-filtering-in-deprecated-po-con-7b9e.md) | 2 | bug | Fix System Management ACL Full Control filtering in deprecated PowerShell collector | powershell, sccm, ldap, acl |
| [`con-96e3`](feature-connect-reported-management-points-to-clients-and-classify-direct-con-96e3.md) | 2 | feature | Connect reported management points to clients and classify direct Tier Zero serving infrastructure | sccm, graph, management-point, distribution-point, tier-zero, privilege-zones, findings |
| [`con-c542`](task-tag-fixture-cases-from-measured-privileged-unprivileged-a-b-con-c542.md) | 2 | task | Tag fixture cases from measured privileged/unprivileged A/B | testing, integration, fixtures, lowpriv |
| [`con-d857`](task-add-takeover-from-parent-cas-to-child-primary-as-possible-assumed-con-d857.md) | 2 | task | Add TAKEOVER from parent CAS to child primary as possible/assumed edge | — |
| [`ope-7da1`](task-wire-socks-proxy-in-mssql-collector-via-shared-proxy-interception-ope-7da1.md) | 2 | task | Wire --socks-proxy in MSSQL collector via shared proxy interception | mssql, proxy |
| [`ope-961c`](task-flesh-out-disableloopbackcheck-and-add-an-ntlm-reflection-relay-e-ope-961c.md) | 2 | task | Flesh out disableLoopbackCheck and add an NTLM-reflection relay edge | sccm, edge, relay, cred |
| [`ope-ad1c`](task-adminservice-wmi-privileged-py-do-not-identify-distribution-point-ope-ad1c.md) | 2 | task | AdminService/WMI (privileged.py) do not identify Distribution Point roles or client-certificate-required status; only HTTP does, so the HTTP skip-g... | sccm, http, distribution-point |
| [`Ope-ew5k`](feature-wmi-collection-Ope-ew5k.md) | 2 | feature | WMI Collection | sccm, collection, wmi |
| [`ope-f173`](task-add-kerberos-to-the-ldap-auth-ladder-when-explicit-credentials-ar-ope-f173.md) | 2 | task | Add Kerberos to the LDAP auth ladder when explicit credentials are provided at the CLI | — |
| [`Ope-gqwo`](feature-cred-6-pxe-media-download-and-policy-decryption-smb-tftp-Ope-gqwo.md) | 2 | feature | CRED-6: PXE Media Download and Policy Decryption (SMB/TFTP) | sccm, cred-6, smb, pxe, credentials |
| [`Ope-padv`](feature-cred-4-local-cim-repository-scraping-bad-opsec-Ope-padv.md) | 2 | feature | CRED-4: Local CIM Repository Scraping (Bad Opsec) | sccm, cred-4, local, credentials, bad-opsec |
| [`Ope-pofz`](feature-add-skip-ad-enum-option-to-suppress-ad-derived-object-creation-Ope-pofz.md) | 2 | feature | Add --skip-ad-enum option to suppress AD-derived object creation | — |
| [`con-53eb`](task-emit-builtin-administrators-as-sysadmin-on-an-sccm-installed-expr-con-53eb.md) | 3 | task | Emit BUILTIN\Administrators as sysadmin on an SCCM-installed Express secondary site database | sccm, mssql, secondary, bloodhound |
| [`con-8d07`](research-assess-remaining-sccm-execution-surfaces-con-8d07.md) | 3 | task | Assess remaining SCCM execution surfaces | sccm, research, execution, coverage |
| [`con-d061`](task-investigate-emitting-sccm-default-collections-as-soon-as-a-site-i-con-d061.md) | 3 | task | Investigate emitting SCCM default collections as soon as a site is known | sccm, graph, collections, design |
| [`ope-6b93`](task-local-only-low-priv-collector-host-gets-no-sccm-clientdevice-node-ope-6b93.md) | 3 | task | Local-only/low-priv collector host gets no SCCM_ClientDevice node (CMBP builds it via Local Upsert-Node) | sccm, clientdevice, lowpriv, collection |
| [`ope-90fc`](task-collapse-duplicate-cross-site-sccmresourceids-to-a-root-parent-si-ope-90fc.md) | 3 | task | Collapse duplicate cross-site SCCMResourceIDs to a root/parent-site-suffixed canonical entry | — |
| [`ope-a214`](task-sccm-edge-composition-property-admin-user-assignallpermissions-ga-ope-a214.md) | 3 | task | SCCM edge Composition property + admin-user AssignAllPermissions gap | sccm, graph, edges, composition, entity-panel |
| [`ope-e10b`](task-emit-sccm-hasnetworkaccessaccount-from-local-collection-naa-from-ope-e10b.md) | 3 | task | Emit SCCM_HasNetworkAccessAccount from Local collection (NAA from client WMI) | sccm, edge, local-collection, naa |
| [`ope-4ba1`](task-make-shared-adclient-credential-summary-warning-flag-name-agnosti-ope-4ba1.md) | 4 | task | Make shared AdClient credential-summary warning flag-name-agnostic (do not name collector-specific CLI flags) | shared-lib, openhound-collector-common, ldap, logging, auth |

## Closed (116)

| Ticket | P | Type | Title | Tags |
|---|---|---|---|---|
| [`con-3354`](bugfix-site-code-conflict-discards-a-real-secondary-site-one-scalar-site-con-3354.md) | 1 | bug | Site-code conflict discards a real secondary site (one scalar site_code per target) | sccm, context, site-discovery, data-loss |
| [`con-401c`](bugfix-collector-console-log-output-does-not-reach-redirected-stdout-con-401c.md) | 1 | bug | Collector console log output does not reach redirected stdout | logging, diagnostics, cli |
| [`con-46f6`](bugfix-ldap-resolved-principals-failed-to-persist-entirely-against-a-rea-con-46f6.md) | 1 | bug | ldap_resolved_principals failed to persist entirely against a real environment | real-env, ldap, dlt |
| [`con-7296`](task-emit-mssql-nodes-edges-as-source-kind-mssql-payload-zip-graph-out-con-7296.md) | 1 | task | Emit MSSQL nodes/edges as source_kind=MSSQL payload + zip graph output on --run-all | sccm, mssql, convert, packaging |
| [`con-ba1f`](bugfix-http-client-trusted-the-ambient-system-environment-proxy-con-ba1f.md) | 1 | bug | HTTP client trusted the ambient system/environment proxy | real-env, http, proxy |
| [`con-c522`](task-clear-14-dependabot-alerts-via-lock-only-dependency-bump-con-c522.md) | 1 | task | Clear 14 Dependabot alerts via lock-only dependency bump | security, dependencies |
| [`ope-0495`](task-sccm-collector-vs-live-cmbp-unit-test-parity-gaps-2026-07-14-comp-ope-0495.md) | 1 | task | SCCM collector vs live CMBP unit-test parity gaps (2026-07-14 comparison) | — |
| [`ope-1201`](bugfix-node-mssql-server-drops-registry-only-sql-servers-coalesce-port-v-ope-1201.md) | 1 | bug | node_mssql_server drops registry-only SQL servers (coalesce port VARCHAR vs INTEGER_LITERAL) | sccm, preproc, mssql, dlt |
| [`Ope-15m7`](task-seed-nodes-edges-audit-Ope-15m7.md) | 1 | task | Seed Nodes / Edges Audit | sccm, graph, audit |
| [`ope-16f5`](task-rename-sccm-node-edge-properties-to-configmanbearpig-ps1-casing-ope-16f5.md) | 1 | task | Rename SCCM node/edge properties to ConfigManBearPig.ps1 casing | sccm, graph, property-naming |
| [`ope-194a`](bugfix-fix-sccm-adminuser-displayname-displayname-case-collision-breaks-ope-194a.md) | 1 | bug | Fix SCCM_AdminUser displayName/displayname case-collision (breaks OpenGraph ingestion) | — |
| [`ope-1950`](task-stage-3-containment-rbac-fan-out-node-edge-property-parity-prepro-ope-1950.md) | 1 | task | Stage 3: Containment + RBAC fan-out + node/edge property parity (preproc/convert port) | sccm, preproc, convert, stage3, edges, properties, parity |
| [`ope-1f49`](task-migrate-sccm-onto-openhound-collector-common-shared-library-ope-1f49.md) | 1 | task | Migrate SCCM onto openhound-collector-common shared library | migration, shared-lib |
| [`ope-255b`](task-stage-7-docs-validation-preproc-convert-port-ope-255b.md) | 1 | task | Stage 7: Docs + validation (preproc/convert port) | sccm, docs, validation, stage7, preproc-convert |
| [`ope-272f`](feature-mssql-openhound-collector-port-mssqlhound-parity-ope-272f.md) | 1 | feature | MSSQL OpenHound collector port (MSSQLHound parity) | mssql, opengraph, port |
| [`ope-2732`](task-fix-remoteregistry-trigger-start-race-double-logoff-in-registry-c-ope-2732.md) | 1 | task | Fix RemoteRegistry trigger-start race + double-logoff in registry collector | registry, smb, bugfix |
| [`ope-2ff3`](task-stage-2-sccm-entities-inline-edges-preproc-convert-port-ope-2ff3.md) | 1 | task | Stage 2: SCCM entities + inline edges (preproc/convert port) | sccm, preproc, convert, stage2, edges, nodes |
| [`ope-3dbc`](bugfix-convert-emits-null-opengraph-properties-bloodhound-schema-validat-ope-3dbc.md) | 1 | bug | Convert emits null OpenGraph properties -> BloodHound schema validation rejects file | convert, opengraph, bloodhound |
| [`ope-3de2`](bugfix-fix-user-nodes-missing-samaccountname-mssql-service-account-ad-us-ope-3de2.md) | 1 | bug | Fix User nodes missing samAccountName (MSSQL service-account + AD-user endpoint resolution) | — |
| [`ope-5271`](bugfix-fix-invalid-server-address-on-netbios-prefixed-account-resolution-ope-5271.md) | 1 | bug | Fix invalid server address on NetBIOS-prefixed account resolution (NAA, sccm_push) | — |
| [`ope-54be`](task-fix-ordered-log-per-host-grouping-always-debug-full-log-rename-lo-ope-54be.md) | 1 | task | Fix ordered-log per-host grouping; always-DEBUG full log; rename logs; truncate HTTP content log | — |
| [`ope-57cf`](bugfix-fix-mssql-login-user-under-population-sysresuse-role-site-sam-acc-ope-57cf.md) | 1 | bug | Fix MSSQL login/user under-population (SysResUse role@site + sam_account_name propagation) | — |
| [`ope-6716`](task-sccm-preproc-convert-stage-5-mssql-nodes-and-edges-ope-6716.md) | 1 | task | SCCM preproc/convert Stage 5 - MSSQL nodes and edges | sccm, stage5, mssql, preproc, convert |
| [`Ope-6cei`](feature-concurrency-parallelism-Ope-6cei.md) | 1 | feature | Concurrency / Parallelism | sccm, performance |
| [`ope-76f1`](task-make-v-enable-verbose-and-add-silent-to-mute-console-output-ope-76f1.md) | 1 | task | Make -v enable VERBOSE and add --silent to mute console output | — |
| [`ope-86f8`](bugfix-realign-coerce-relay-disable-possible-edges-null-ntlm-windows-def-ope-86f8.md) | 1 | bug | Realign coerce/relay --disable-possible-edges: NULL NTLM = Windows-default-vulnerable (match CMBP) | — |
| [`ope-9271`](task-stage-4-samehostas-localadminrequired-clientdevice-dedup-preproc-ope-9271.md) | 1 | task | Stage 4: SameHostAs + LocalAdminRequired + ClientDevice dedup (preproc/convert port) | sccm, preproc, convert, stage4 |
| [`ope-a88e`](task-stage-1-hardening-sms-r-usergroup-group-resolution-node-site-node-ope-a88e.md) | 1 | task | Stage 1 hardening: SMS_R_UserGroup group resolution + node_site/node_group/role real-data fixes | sccm, preproc, collect, group-resolution, real-data |
| [`ope-d820`](task-stage-6-coerce-and-relay-possible-edges-preproc-convert-port-ope-d820.md) | 1 | task | Stage 6: Coerce-and-relay possible edges (preproc/convert port) | sccm, graph, relay, preproc, convert, possible-edges |
| [`ope-df0e`](bugfix-fix-sccm-assignallpermissions-db-every-site-over-emission-own-sit-ope-df0e.md) | 1 | bug | Fix SCCM_AssignAllPermissions DB->every-site over-emission (own-site only) | — |
| [`ope-e191`](feature-recursively-expand-group-members-of-genericall-holders-on-system-ope-e191.md) | 1 | feature | Recursively expand group members of GenericAll holders on System Management container | sccm, ldap, acl, recursion, takeover |
| [`ope-ec50`](bugfix-fix-sccm-clientdevice-name-missing-sitecode-suffix-ope-ec50.md) | 1 | bug | Fix SCCM_ClientDevice name missing @siteCode suffix | — |
| [`ope-ff28`](task-stage-8-1-mssqlhound-output-adapter-convert-validator-envelope-ope-ff28.md) | 1 | task | Stage 8.1: MSSQLHound output adapter (convert -> validator envelope) | mssql, adapter, output, validators |
| [`Ope-o008`](task-verify-coerceandrelaytosmb-lifecycle-collection-to-postprocessing-Ope-o008.md) | 1 | task | Verify CoerceAndRelayToSMB Lifecycle (Collection to Postprocessing) | sccm, audit, relay, smb |
| [`con-0170`](bugfix-guard-the-remote-sitesigncert-x-509-parse-and-log-parse-failures-con-0170.md) | 2 | bug | Guard the remote sitesigncert X.509 parse and log parse failures distinctly | http, sccm, robustness, logging |
| [`con-2249`](feature-emit-hassession-from-mssqlsvc-spn-host-to-service-account-during-con-2249.md) | 2 | feature | Emit HasSession from MSSQLSvc SPN host to service account during low-priv LDAP | sccm, ldap, mssql, lowpriv, edges |
| [`con-3be4`](task-refresh-readme-md-and-architecture-md-against-current-code-con-3be4.md) | 2 | task | Refresh README.md and ARCHITECTURE.md against current code | docs, readme, architecture |
| [`con-5e71`](feature-emit-sccm-clientdevice-samehostas-from-spn-during-low-priv-collec-con-5e71.md) | 2 | feature | Emit SCCM_ClientDevice + SameHostAs from SPN during low-priv collection | sccm, lowpriv, edges, clientdevice |
| [`con-6198`](bugfix-sccm-coerceandrelaytoadminservice-not-produced-by-low-priv-collec-con-6198.md) | 2 | bug | SCCM_CoerceAndRelayToAdminService not produced by low-priv collection | sccm, lowpriv, edges, relay |
| [`con-6677`](bugfix-wire-integration-harness-low-privilege-mode-to-a-cli-flag-con-6677.md) | 2 | bug | Wire integration harness low-privilege mode to a CLI flag | testing, integration, cli, lowpriv |
| [`con-7842`](task-adopt-openhound-collector-common-v0-1-2-baseline-candidate-compar-con-7842.md) | 2 | task | Adopt openhound-collector-common v0.1.2: baseline/candidate compare orientation, regression exit codes, three-way privilege flag | testing, integration, cli, compare |
| [`con-81c2`](task-quiet-expected-failure-logs-remoteregistry-keys-transform-downgra-con-81c2.md) | 2 | task | Quiet expected-failure logs: RemoteRegistry keys, transform downgrade, probe levels, impacket SyntaxWarning -type task -priority 1 -description 146... | — |
| [`con-8a28`](task-silence-expected-access-denied-noise-on-non-admin-runs-show-the-z-con-8a28.md) | 2 | task | Silence expected access-denied noise on non-admin runs; show the zip path in the --run-all summary | sccm, logging, registry, wmi, run-all |
| [`con-ab59`](bugfix-get-mssql-settings-cannot-see-named-sql-instances-every-probed-re-con-ab59.md) | 2 | bug | get_mssql_settings cannot see named SQL instances -- every probed registry path is default-instance only | sccm, registry, mssql, epa |
| [`con-acdd`](task-integration-runner-conflates-no-such-edge-with-edge-rejected-by-p-con-acdd.md) | 2 | task | Integration runner conflates 'no such edge' with 'edge rejected by property match' | testing, integration, shared-lib, diagnostics |
| [`con-be15`](bugfix-review-mssql-server-inclusion-cm-site-attribution-for-the-passive-con-be15.md) | 2 | bug | Review MSSQL_Server inclusion + CM_<site> attribution for the passive site server | sccm, mssql, preproc, inference |
| [`con-be32`](task-ci-red-help-substring-tests-break-under-forced-colour-and-narrow-con-be32.md) | 2 | task | CI red: --help substring tests break under forced colour and narrow terminals -type bug -priority 1 -tags testing,ci,cli,help -assignee cthompson -... | — |
| [`con-c509`](bugfix-secondary-sites-should-not-inherit-primary-site-mssql-sysadmin-lo-con-c509.md) | 2 | bug | Secondary sites should not inherit primary-site MSSQL sysadmin/login assumptions | sccm, mssql, preproc, secondary-site |
| [`con-e455`](bugfix-install-filter-leaks-the-log-prefix-filter-across-tests-breaking-con-e455.md) | 2 | bug | install_filter() leaks the log-prefix filter across tests, breaking later log assertions | testing, logging, test-isolation |
| [`ope-00ca`](task-sccm-collect-silence-dlt-progress-bars-by-default-progress-off-ope-00ca.md) | 2 | task | SCCM collect: silence dlt progress bars by default (--progress off) | sccm, cli, logging |
| [`ope-0112`](task-concurrent-per-host-collection-framework-reusable-engine-sccm-stu-ope-0112.md) | 2 | task | Concurrent per-host collection framework (reusable engine + SCCM stubs) -type task -priority 1 -description Build the portable phased_pipeline engi... | — |
| [`ope-065f`](task-port-test-epa-matrix-as-live-epa-validation-harness-impacket-rrp-ope-065f.md) | 2 | task | Port test-epa-matrix as live EPA validation harness (impacket rrp+scmr) | sccm, mssql, epa, validation, matrix, impacket |
| [`ope-0947`](task-wire-collected-but-unread-site-code-and-role-sources-into-preproc-ope-0947.md) | 2 | task | Wire collected-but-unread site-code and role sources into preprocess (site_hierarchy D5 + node_computer orphaned roles) | sccm, lowpriv, preprocess, collection |
| [`ope-0f66`](task-local-py-mypy-31-0-cross-resource-state-on-sourcecontext-unresolv-ope-0f66.md) | 2 | task | local.py mypy 31->0: cross-resource state on SourceContext + unresolved-target guards + typed logger | sccm, local, typing, tech-debt |
| [`ope-1172`](task-test-different-port-named-instance-ope-1172.md) | 2 | task | Test different port / named instance | — |
| [`ope-140f`](task-collect-summary-prints-real-next-step-commands-instead-of-placeho-ope-140f.md) | 2 | task | Collect summary prints real next-step commands instead of placeholders | — |
| [`ope-1d06`](bugfix-adminservice-read-timeout-silently-reported-as-collected-0-ope-1d06.md) | 2 | bug | AdminService read timeout silently reported as 'Collected 0' | logging, adminservice, sccm |
| [`ope-215a`](task-return-single-fsp-hostname-from-parse-mp-capabilities-ope-215a.md) | 2 | task | Return single fsp_hostname from _parse_mp_capabilities -type chore -priority 2 -tags sccm,ldap,fsp -assignee cthompson -description Change _parse_m... | — |
| [`ope-2419`](task-remove-direct-bloodhound-ce-upload-from-the-published-packages-ope-2419.md) | 2 | task | Remove direct BloodHound CE upload from the published packages | bloodhound, cleanup, sccm, packaging |
| [`ope-2f15`](task-rename-sccm-edge-kinds-to-match-schema-json-sccm-mssql-namespacin-ope-2f15.md) | 2 | task | Rename SCCM edge kinds to match schema.json (SCCM_/MSSQL_ namespacing) | sccm, edge, schema |
| [`ope-334f`](task-windows-safe-core-log-rotation-copy-truncate-per-run-timestamped-ope-334f.md) | 2 | task | Windows-safe core log rotation: copy+truncate + per-run timestamped openhound.log --type task --priority 2 --description OpenHound core attaches a ... | — |
| [`ope-38ad`](chore-merge-adminservice-wmi-collectors-into-privileged-py-genericize-w-ope-38ad.md) | 2 | chore | Merge AdminService + WMI collectors into privileged.py; genericize WmiClient | sccm, refactor, collectors, wmi, adminservice, dry, simplify |
| [`ope-3d28`](task-implement-mssql-per-host-collector-ope-3d28.md) | 2 | task | Implement MSSQL per-host collector -type task -priority 2 -description Port Invoke-MSSQLCollection from ConfigManBearPig.ps1 into the per-host pipe... | — |
| [`ope-3f2a`](feature-sms-provider-wmi-fallback-collection-adminservice-mirror-ope-3f2a.md) | 2 | feature | SMS Provider WMI fallback collection (AdminService mirror) | sccm, collection, wmi |
| [`ope-4483`](task-smb-collection-port-from-powershell-ope-4483.md) | 2 | task | SMB Collection (Port from PowerShell) | sccm, smb, collector, collect |
| [`ope-46ef`](task-move-mssql-epa-test-py-into-tests-as-test-mssql-epa-py-ope-46ef.md) | 2 | task | Move mssql_epa_test.py into tests/ as test_mssql_epa.py | tests, refactor |
| [`ope-4787`](task-add-kerberos-to-smb-sso-py-ope-4787.md) | 2 | task | Add Kerberos to smb_sso.py | — |
| [`ope-4c6f`](task-collect-summary-replace-directory-scan-with-true-per-run-dlt-metr-ope-4c6f.md) | 2 | task | Collect summary: replace directory scan with true per-run dlt metric | sccm, collect, summary, tech-debt |
| [`Ope-4tdt`](feature-dconly-mode-dc-only-flag-Ope-4tdt.md) | 2 | feature | DCOnly Mode (--dc-only flag) | sccm, collection, opsec |
| [`ope-5186`](task-quiet-expected-non-sccm-client-root-ccm-namespace-error-in-local-ope-5186.md) | 2 | task | Quiet expected non-SCCM-client root\CCM namespace error in local collector | sccm, local, logging |
| [`ope-6569`](task-quiet-expected-http-smb-fallback-table-misses-in-preproc-warning-ope-6569.md) | 2 | task | Quiet expected http_/smb_ fallback-table misses in preproc (WARNING->DEBUG when a privileged transport ran) | sccm, logging, preproc |
| [`ope-676f`](task-implement-smb-per-host-collector-ope-676f.md) | 2 | task | Implement SMB per-host collector -type task -priority 2 -description Port Invoke-SMBCollection from ConfigManBearPig.ps1 into the per-host pipeline... | — |
| [`ope-6aa7`](feature-split-ad-nodes-edges-into-a-separate-untagged-opengraph-file-ope-6aa7.md) | 2 | feature | Split AD nodes/edges into a separate untagged OpenGraph file | sccm, convert, preproc, opengraph, ad, output |
| [`ope-7313`](task-testing-panel-reserve-rich-help-panel-define-its-flags-dry-run-au-ope-7313.md) | 2 | task | Testing panel: reserve rich_help_panel; define its flags (dry-run / auth pre-flight) later | sccm, cli, help, testing |
| [`ope-7e54`](task-implement-remoteregistry-per-host-collector-ope-7e54.md) | 2 | task | Implement RemoteRegistry per-host collector -type task -priority 2 -description Port Invoke-RemoteRegistryCollection from ConfigManBearPig.ps1 into... | — |
| [`ope-7f61`](chore-fix-readme-edge-count-banner-miscount-stages-1-2-11-not-10-ope-7f61.md) | 2 | chore | Fix README edge-count banner miscount (Stages 1-2 = 11, not 10) | sccm, docs, readme |
| [`ope-8b99`](task-fix-truncated-full-url-verbose-log-in-local-client-log-scrape-ope-8b99.md) | 2 | task | Fix truncated full-URL verbose log in local client-log scrape | — |
| [`ope-8c44`](task-direct-bloodhound-ce-upload-schema-results-from-sccm-via-shared-o-ope-8c44.md) | 2 | task | Direct BloodHound CE upload (schema + results) from SCCM via shared openhound-collector-common uploader | sccm, bloodhound, upload, shared-lib, collector-common |
| [`Ope-8wi2`](feature-upload-directly-to-bloodhound-Ope-8wi2.md) | 2 | feature | Upload Directly to BloodHound | sccm, bloodhound, output |
| [`ope-9989`](task-make-hasuser-edges-abuse-info-less-prescriptive-ope-9989.md) | 2 | task | Make HasUser edges' abuse info less prescriptive | sccm, edge-help, docs |
| [`ope-9d62`](task-implement-http-per-host-collector-ope-9d62.md) | 2 | task | Implement HTTP per-host collector -type task -priority 2 -description Port Invoke-HTTPCollection from ConfigManBearPig.ps1 into the per-host pipeli... | — |
| [`ope-aa39`](task-add-entity-panel-help-content-to-sccm-edge-property-bags-ope-aa39.md) | 2 | task | Add entity-panel help content to SCCM edge property bags | sccm, graph, entity-panel, edges |
| [`ope-afc8`](bugfix-sccm-hasmember-edge-wrongly-lands-on-computer-nodes-for-non-clien-ope-afc8.md) | 2 | bug | SCCM_HasMember edge wrongly lands on Computer nodes for non-client collection members | — |
| [`ope-b287`](task-implement-adminservice-per-host-collector-ope-b287.md) | 2 | task | Implement AdminService per-host collector -type task -priority 2 -description Port Invoke-AdminServiceCollection from ConfigManBearPig.ps1 into the... | — |
| [`ope-b916`](feature-wire-sccm-version-cve-fingerprinting-into-http-collection-site-no-ope-b916.md) | 2 | feature | Wire SCCM version->CVE fingerprinting into HTTP collection + site node | sccm, http, preproc, convert, cve, version |
| [`Ope-bmyk`](feature-abuse-info-on-edges-Ope-bmyk.md) | 2 | feature | Abuse Info on Edges | sccm, graph, ux |
| [`ope-c0c0`](bugfix-sccm-clientdevice-lastonlinetime-lastofflinetime-always-empty-c-n-ope-c0c0.md) | 2 | bug | SCCM_ClientDevice lastOnlineTime/lastOfflineTime always empty (c_n_ vs cn_ raw column typo) | sccm, clientdevice, preproc |
| [`ope-c141`](task-populate-all-ad-node-properties-computer-user-group-to-cmbp-parit-ope-c141.md) | 2 | task | Populate all AD node properties (Computer/User/Group) to CMBP parity instead of relying on SharpHound | sccm, graph, ldap, ad-parity |
| [`ope-c660`](task-implement-wmi-per-host-collector-ope-c660.md) | 2 | task | Implement WMI per-host collector -type task -priority 2 -description Port Invoke-SmsProviderWmiCollection from ConfigManBearPig.ps1 into the per-ho... | — |
| [`ope-c8cc`](task-port-mssqlhound-testepa-network-epa-scan-into-get-extended-protec-ope-c8cc.md) | 2 | task | Port MSSQLHound TestEPA network EPA scan into _get_extended_protection_settings | sccm, mssql, epa, tds, ntlm, relay |
| [`ope-cc0f`](task-rename-socks-proxy-flag-to-x-proxy-ope-cc0f.md) | 2 | task | Rename --socks-proxy flag to -x / --proxy | sccm |
| [`ope-d57d`](task-shared-http-client-negotiate-auth-for-adminservice-http-collector-ope-d57d.md) | 2 | task | Shared HTTP client (Negotiate auth) for AdminService + HTTP collectors | sccm, http, auth, negotiate, adminservice |
| [`ope-e512`](task-per-domain-collector-pipeline-to-rerun-ldap-dns-against-discovere-ope-e512.md) | 2 | task | Per-domain collector pipeline to rerun LDAP/DNS against discovered domains | — |
| [`ope-e739`](bugfix-inferred-cmrcservice-clients-attached-to-cas-root-instead-of-a-pr-ope-e739.md) | 2 | bug | Inferred CmRcService clients attached to CAS root instead of a Primary site | sccm, possible-client, cmbp-parity, has-client |
| [`ope-f1ce`](bugfix-graph-array-properties-emitted-in-nondeterministic-order-ope-f1ce.md) | 2 | bug | Graph array properties emitted in nondeterministic order | convert, determinism, sccm |
| [`ope-f27c`](task-collect-sccm-run-all-end-to-end-flag-shared-orchestration-lib-fn-ope-f27c.md) | 2 | task | collect sccm --run-all: end-to-end flag + shared orchestration lib fn | — |
| [`ope-fb99`](task-emit-missing-sccm-node-edge-properties-clientdevice-extras-site-s-ope-fb99.md) | 2 | task | Emit missing SCCM node/edge properties (ClientDevice extras, Site.siteSystemRoles, IsMappedTo.SCCMInfra) to CMBP parity | sccm, graph |
| [`ope-fbb0`](task-route-all-sccm-collection-traffic-through-socks-proxy-shared-inte-ope-fbb0.md) | 2 | task | Route ALL SCCM collection traffic through --socks-proxy (shared interception) | sccm |
| [`ope-feb0`](bugfix-bloodhound-upload-only-cli-path-is-silent-no-operator-feedback-fa-ope-feb0.md) | 2 | bug | BloodHound upload-only CLI path is silent (no operator feedback; failed upload still exits 0) | sccm, bloodhound, upload, cli, observability |
| [`Ope-l6fu`](feature-tds-and-epa-implementation-coverage-Ope-l6fu.md) | 2 | feature | TDS and EPA Implementation Coverage | sccm, mssql, relay |
| [`Ope-scp1`](task-audit-variables-leaking-across-python-scopes-Ope-scp1.md) | 2 | task | Audit Variables Leaking Across Python Scopes | sccm, audit, python, scope |
| [`Ope-vpdw`](feature-add-resolver-option-for-custom-dns-nameserver-Ope-vpdw.md) | 2 | feature | Add --resolver option for custom DNS nameserver | — |
| [`con-727a`](task-edge-hascurrentuser-ps1-dev-domainuser-fails-on-lab-state-not-cod-con-727a.md) | 3 | task | edge-hascurrentuser-ps1-dev-domainuser fails on lab state, not code -- domainuser is not logged on to PS1-DEV | sccm, integration, fixtures, lab |
| [`con-7741`](task-sms-provider-probe-is-skipped-when-port-80-is-filtered-despite-be-con-7741.md) | 3 | task | SMS Provider probe is skipped when port 80 is filtered despite being HTTPS-only | sccm, http, lowpriv, collection |
| [`con-894a`](task-expose-the-system-management-container-s-dn-as-a-queryable-lowerc-con-894a.md) | 3 | task | Expose the System Management container's DN as a queryable lowercase distinguishedname property | cypher, container, graph |
| [`con-8a33`](bugfix-guard-ticket-base64-krb-cred-decoding-in-smb-sso-py-and-wmi-py-con-8a33.md) | 3 | bug | Guard --ticket base64/KRB-CRED decoding in smb_sso.py and wmi.py | sccm, auth, kerberos, ux, robustness |
| [`con-a4ec`](task-adopt-stagepaths-graph-zip-once-openhound-collector-common-is-rel-con-a4ec.md) | 3 | task | Adopt StagePaths.graph_zip once openhound-collector-common is released | sccm, run-all, shared-lib |
| [`con-edee`](task-reconcile-sccm-assignallpermissions-sms-provider-hosts-count-agai-con-edee.md) | 3 | task | Reconcile SCCM_AssignAllPermissions SMS-Provider-hosts count against PS1 logic | sccm, fixtures, mssql, lowpriv |
| [`ope-272e`](task-ldap-pass-the-hash-nt-hash-support-placeholder-ope-272e.md) | 3 | task | LDAP pass-the-hash (--nt-hash) support — placeholder | sccm, ldap, pth, placeholder |
| [`ope-50cc`](bugfix-edge-help-scope-test-red-since-genericall-became-an-emitted-kind-ope-50cc.md) | 3 | bug | edge_help scope test red since GenericAll became an emitted kind | tests, edge-help, sccm |
| [`ope-b1e8`](bugfix-dead-collect-flag-sms-sms-provider-accepted-but-ignored-ope-b1e8.md) | 3 | bug | Dead collect flag: --sms / --sms-provider accepted but ignored | sccm, cli, collect |
| [`ope-b7b2`](task-wire-nt-hash-ticket-into-ldap-smb-remoteregistry-mssql-auth-paths-ope-b7b2.md) | 3 | task | Wire --nt-hash / --ticket into LDAP, SMB, RemoteRegistry, MSSQL auth paths | sccm, auth, pth, ptt, credentials, deferred |
| [`ope-c8dd`](chore-write-openhound-sccm-collector-readme-md-ope-c8dd.md) | 3 | chore | Write OpenHound SCCM collector README.md | sccm, docs, readme |
| [`ope-da2a`](task-filter-debug-per-host-py-to-specific-collectors-mirror-m-ope-da2a.md) | 3 | task | Filter debug_per_host.py to specific collectors (mirror -m) | — |
| [`Ope-f3di`](chore-logging-audit-ensure-all-conditional-branches-have-appropriate-lo-Ope-f3di.md) | 3 | chore | Logging Audit: Ensure All Conditional Branches Have Appropriate Log Messages | sccm, logging, observability |
| [`ope-f651`](task-migrate-sccm-extension-onto-openhound-collector-common-shared-lib-ope-f651.md) | 3 | task | Migrate SCCM extension onto openhound-collector-common shared library | sccm, refactor, shared-lib |
