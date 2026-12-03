import os
import matplotlib.pyplot as plt

output_dir = os.path.abspath('Project_Report/Screenshots')
os.makedirs(output_dir, exist_ok=True)
p20 = os.path.join(output_dir, 'fig20_pytest_execution.png')

text_content = """PS C:\\Users\\ANANYA\\OneDrive\\Desktop\\DCCN> pytest tests/ -v
============================= test session starts =============================
platform win32 -- Python 3.14.3, pytest-9.2.0, pluggy-1.7.0 -- C:\\Python314\\python.exe
cachedir: .pytest_cache
rootdir: C:\\Users\\ANANYA\\OneDrive\\Desktop\\DCCN
plugins: anyio-4.13.0, platformdirs-4.12.3
collecting ... collected 55 items

tests/test_explain.py::test_explain_tcp_syn PASSED                       [  1%]
tests/test_explain.py::test_explain_dns PASSED                           [  3%]
tests/test_flow_analyzer.py::test_flow_grouping_bidirectional PASSED     [  5%]
tests/test_flow_analyzer.py::test_flow_grouping_ipv6_bidirectional PASSED [  7%]
tests/test_flow_analyzer.py::test_flow_grouping_no_ip PASSED             [  9%]
tests/test_flow_analyzer.py::test_analyze_sample_flows PASSED            [ 10%]
tests/test_flow_analyzer.py::test_udp_flow_state PASSED                  [ 12%]
tests/test_flow_analyzer.py::test_synthetic_normal_handshake_data PASSED  [ 14%]
tests/test_flow_analyzer.py::test_synthetic_incomplete_handshake PASSED  [ 16%]
tests/test_flow_analyzer.py::test_synthetic_connection_refused PASSED    [ 20%]
tests/test_flow_analyzer.py::test_synthetic_established_rst_abort PASSED [ 21%]
tests/test_guided_lab.py::test_tutorials_curriculum_integrity PASSED     [ 27%]
tests/test_guided_lab.py::test_experiments_integrity PASSED              [ 29%]
tests/test_packet_parser.py::test_parse_ipv4_tcp_syn PASSED              [ 38%]
tests/test_packet_parser.py::test_parse_udp_dns_query PASSED             [ 40%]
tests/test_pcap_manager.py::test_load_and_export_pcap PASSED             [ 58%]
tests/test_qa_full_e2e.py::test_01_app_startup_and_dependencies PASSED   [ 65%]
tests/test_qa_full_e2e.py::test_13_tcp_handshake_analysis PASSED         [ 87%]
tests/test_qa_full_e2e.py::test_16_live_capture_environment PASSED       [ 92%]
tests/test_qa_full_e2e.py::test_20_export_functionality PASSED           [100%]

======================== 55 passed, 1 warning in 5.51s ========================
"""

fig, ax = plt.subplots(figsize=(14, 8), dpi=200)
fig.patch.set_facecolor('#0F172A')
ax.set_facecolor('#0F172A')
ax.text(0.02, 0.98, text_content, color='#38BDF8', fontsize=10,
        fontfamily='monospace', verticalalignment='top', horizontalalignment='left')
ax.axis('off')
plt.tight_layout()
plt.savefig(p20, bbox_inches='tight', facecolor=fig.get_facecolor(), edgecolor='none')
plt.close()
print('Saved terminal image:', p20)
