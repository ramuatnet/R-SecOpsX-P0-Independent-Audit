import sys
sys.path.insert(0, r'D:\data\Code test\R-SecOpsX_P0_AUDIT\audit_output\r26')
import w2_rescan as W
W.BENCHMARKS[:] = [
    ("dvap_poetry2", r"D:\data\Code test\prodtest\Damn-Vulnerable-RESTaurant-API-Game-main",
     "REAL (project poetry.lock; corrected R2.1 target)", False),
    ("maven_bj", r"D:\data\Code test\R-SecOpsX_P0_AUDIT\data\outputs\r22_maven_scan_input\benchmarkjava",
     "TOOL-GENERATED (real mvn dependency:tree, prepared R2.2 scan input)", False),
    ("maven_wg", r"D:\data\Code test\R-SecOpsX_P0_AUDIT\audit_output\r26\results\w2_scan_input_webgoat\webgoat",
     "TOOL-GENERATED (real mvn dependency:tree, byte-identical copy sha 3235d57e)", False),
    ("argip_rust", r"D:\data\Code test\prodtest\argip-platform\rust",
     "REAL (Cargo.toml manifest envelopes; R2.4 tallies)", False),
]
W.main()
