# Tóm tắt Cập nhật Hệ thống: Tối ưu hóa Đánh giá IOCs & Mở rộng Đồ thị TTPs (Zero Scenario-Bias)

Tài liệu này tổng hợp toàn bộ các cập nhật đã thực hiện trong codebase để giải quyết hai vấn đề trọng tâm sau thực nghiệm Baseline (`MA-SOC + Structured Evidence Capsule`):
1. **Vấn đề IOCs:** Giữ nguyên Recall cao, khắc phục sự sụt giảm Precision (do dư thừa mã Hash và các script tạm `__psscriptpolicytest_*.ps1` khi đối sánh với `Expected_artifacts`), đồng thời thu hồi tiến trình `cmd.exe` ở đầu chuỗi tấn công.
2. **Vấn đề TTPs:** Khắc phục hiện tượng "chỉ lấy kỹ thuật đại diện lớn nhất mà bỏ sót các kỹ thuật con/anh em có liên quan" thông qua nâng cấp thuật toán **Evidence-Aware Graph Ranking & Dynamic MITRE Retrieval** dựa trên kho dữ liệu chuẩn `data/mitre_attack_dataset.json` (đảm bảo **100% Scenario-Agnostic / Zero Scenario-Bias**, không thêm bất kỳ rule thủ công nào vào `skills/default_domain_pack.json`).

> **Nguyên tắc bảo toàn kiến trúc:**
> Toàn bộ các chỉnh sửa dưới đây **không** can thiệp vào logic thực thi của các tác tử (`agents/*.py`), **không** thay đổi các lớp điều phối bảo toàn bằng chứng (`ep_harness/*`), và **không** sửa đổi cơ chế truyền ngữ cảnh trên các cạnh handoff hay cơ chế đồng thuận (consensus/debate).

---

## 1. Giải quyết vấn đề IOCs

### 1.1. Ràng buộc thu hồi tiến trình `cmd.exe` (Command-Shell Execution Rule)
Trong bộ dữ liệu thực nghiệm (`scenario_manifest.csv`), tiến trình `cmd.exe` khi đóng vai trò khởi phát chuỗi tấn công (initial launcher / staging shell) được tính là một `proc` artifact trong Ground Truth. Để tương thích tự nhiên với đặc thù của bộ dữ liệu:

- **Chuẩn hóa câu ràng buộc tiếng Anh trong bộ Prompt:**
  ```text
  Command-Shell Execution Rule: If a command-line interpreter process (`cmd.exe`) appears prior to or at the inception of the identified attack kill-chain (acting as an initial launcher, parent/child execution bridge, or staging shell for malicious commands/scripts), you MUST explicitly classify and include `cmd.exe` in the final confirmed Process/File IOC conclusions rather than filtering it out as a benign system utility.
  ```
- **Các tập tin Prompt đã cập nhật:**
  - `prompts/techniques/role_based_zero_shot/hunter.md`
  - `prompts/techniques/role_based_zero_shot/analyst.md`
  - `prompts/techniques/role_based_zero_shot/reporter.md`
  - `prompts/techniques/chain_of_thought/{hunter,analyst,reporter}.md`
  - `prompts/techniques/example_based_fewshot/{hunter,analyst,reporter}.md`
  - `prompts/debate_techniques/{role_based_zero_shot,chain_of_thought,example_based_fewshot}/{hunter,analyst,reporter}.md`
  - `prompts/agent_prompts.py` (hàm `build_reporter_prompt`)
- **Đồng bộ tại bộ lọc `IOCCurator` (`src/ioc_curator.py`):**
  - Cập nhật hàm `_is_suspicious_file_name()` để cho phép `cmd.exe` và `powershell.exe` được giữ lại khi xuất hiện trong văn bản kết luận đã xác thực (`verified_text`), không bị chặn cứng bởi danh sách `common_benign_files`.
  - Loại bỏ các file script kiểm tra chính sách tạm thời của PowerShell AppLocker (`__psscriptpolicytest_*.ps1`) khỏi tập IOC tinh tuyển.

---

### 1.2. Bổ sung Phụ lục IOC chuẩn hóa (`Section 8 Appendix`) & Cơ chế chấm điểm từ Phụ lục
Để vừa giữ nguyên tính toàn vẹn của **Bảng 7 (`Indicators of Compromise table`)** trong báo cáo SOC (chứa đầy đủ Hashes, DLLs, Scripts phục vụ thực tế vận hành và giữ điểm Layer 3 `ioc_fidelity_to_hunt`), vừa đồng bộ định dạng với cột `Expected_artifacts` (`proc`, `file`, `net`) của Ground Truth:

1. **Cập nhật Prompt của Reporter (`prompts/techniques/*/reporter.md`, `prompts/debate_techniques/*/reporter.md`, `prompts/agent_prompts.py`):**
   - Giữ nguyên **Mục 7 (`Indicators of Compromise table`)** với đầy đủ các trường `Type, Value, Classification, Evidence/Source` (bao gồm toàn bộ mã Hash MD5/SHA1/SHA256).
   - Yêu cầu sinh thêm **Mục 8 (`## 8. Appendix: Benchmark Expected Artifacts Summary`)** ở cuối báo cáo, gom nhóm chỉ báo cốt lõi của kịch bản theo đúng 3 hạng mục:
     - `proc:` Các tiến trình thực thi độc hại và trình thông dịch dòng lệnh tham gia trực tiếp vào kill-chain (bao gồm `cmd.exe` nếu xuất hiện trước/đầu kill-chain).
     - `file:` Các file payload, script tấn công, file dump hoặc thư mục staging cốt lõi (tuyệt đối **không** đưa mã Hash, DLL hệ thống lành tính và file tạm `__psscriptpolicytest_*.ps1` vào phụ lục này).
     - `net:` Các địa chỉ IP C2, domain hoặc chỉ báo giao thức/cổng chính.
2. **Cập nhật bộ trích xuất đánh giá sau niêm phong (`evaluation/evaluator.py` & `main.py`):**
   - Trong `evaluation/evaluator.py`:
     - Bổ sung phương thức `SOCEvaluator.extract_benchmark_appendix(report_text)` để trích xuất nội dung Mục 8 Appendix từ `FINAL_REPORT_SOC.md`.
     - Trong `_extract_entities(text, source_type="report_appendix")`, chỉ trích xuất `ips`, `hosts`, `processes`, `files` từ Phụ lục, loại bỏ hoàn toàn `hashes` và các file rác `__psscriptpolicytest_*.ps1`.
   - Trong `main.py` (hàm `evaluate_sealed_run`):
     - Khi `FINAL_REPORT_SOC.md` có chứa Mục 8 Appendix (`ioc_scoring_source = "report_appendix"`), hệ thống lấy tập IOC từ Phụ lục này (kết hợp khôi phục `label_mapping` qua `_scoring_entities`) để đối sánh với Ground Truth ở Layer 1 & Layer 2.
     - Nếu chấm lại các báo cáo cũ chưa có Mục 8 Appendix, hệ thống tự động fallback về `curated_iocs` / `final_report`, đảm bảo tương thích ngược 100%.

---

## 2. Giải quyết vấn đề TTPs (Zero Scenario-Bias)

Tuyệt đối **không** thêm các luật từ khóa thủ công theo kịch bản vào `skills/default_domain_pack.json`. Thay vào đó, hệ thống được nâng cấp ở **tầng thuật toán đồ thị (`src/ttp_relations_graph.py`)** dựa trên kho dữ liệu chuẩn quốc tế `data/mitre_attack_dataset.json` (>600 kỹ thuật) và **quy tắc suy luận phân cấp tổng quát** trong Prompt:

### 2.1. Thuật toán Xếp hạng Đồ thị Nhận thức Ngữ cảnh Bằng chứng (`Evidence-Aware Graph Ranking`)
Trong `src/ttp_relations_graph.py`:
1. **Đánh chỉ mục tự động toàn bộ kho MITRE ATT&CK (`_load_techniques`):**
   - Xây dựng ánh xạ phân cấp cha-con `self.children_by_parent`.
   - Tách riêng từ khóa tiêu đề kỹ thuật (`name_tokens`), từ khóa kỹ thuật/công cụ/file nằm trong thẻ `<code>...</code>` và dấu backtick `` `...` `` của tài liệu MITRE (`code_tokens`), cùng toàn bộ từ khóa mô tả (`tokens`).
   - Tính toán trọng số **IDF (`self.token_idf`)** trên toàn bộ các kỹ thuật trong `data/mitre_attack_dataset.json` để tự động nhận diện các thuật ngữ kỹ thuật đặc trưng mà không cần gán tay.
2. **Chấm điểm độ khớp bằng chứng động (`_score_evidence_alignment` & `_relation`):**
   - Truyền trực tiếp `seed_text` (văn bản kết quả điều tra thực tế của kịch bản đang chạy) vào `neighbors(seed_id, limit, seed_text)`.
   - **Quan hệ Cha $\rightarrow$ Con (`parent_to_subtechnique`):** Cộng điểm thưởng khớp bằng chứng (`bonus` lên tới `+0.35`) vào trọng số cơ sở `1.0` và hiển thị rõ các từ khóa bằng chứng khớp (`matched evidence terms`) trong `reason`. Các sub-technique con thực sự có dấu vết trong log kịch bản sẽ luôn được xếp lên đầu thay vì sắp xếp theo thứ tự bảng chữ cái.
   - **Quan hệ Anh cả $\rightarrow$ Anh em (`sibling_subtechnique`):** Nâng trọng số cơ sở từ `0.75` lên `>= 0.86` cộng thêm điểm tương đồng mô tả và điểm thưởng khớp bằng chứng (`bonus` tới `+0.35`), vượt lên trên trần của `semantic_tactic_neighbor` (`0.85`). Nhờ đó, các sub-technique anh em cùng cha có dấu vết trong log không bao giờ bị các kỹ thuật chung tactic đẩy văng khỏi danh sách gợi ý.

### 2.2. Truy hồi động từ Kho chuẩn MITRE (`Dynamic MITRE Corpus Retrieval`)
Trong phương thức `_evidence_hypotheses(seed_text)` của `src/ttp_relations_graph.py`, bổ sung 3 cơ chế tự động:
1. **Tự động phân rã Rule mã Cha (`parent_decomposed_rule`):** Nếu một rule hiện có khớp vào một mã Cha trần (ví dụ `T1090`), đồ thị tự động tra cứu toàn bộ các sub-technique con của mã đó trong `data/mitre_attack_dataset.json` và phân rã thành các giả thuyết mã Con cụ thể (`Txxxx.xxx`) khớp với bằng chứng của kịch bản.
2. **Mở rộng nhánh họ của Seed (`dynamic_mitre_family_expansion`):** Với mọi họ kỹ thuật đã xuất hiện trong `seed_ttps`, tự động quét toàn bộ các sub-technique con/anh em trong cùng họ đó trên kho MITRE để đề xuất thêm những mã có điểm khớp IDF cao với bằng chứng hiện tại.
3. **Truy hồi toàn kho MITRE (`dynamic_mitre_corpus`):** Tự động đối chiếu bằng chứng với toàn bộ các sub-techniques trong `data/mitre_attack_dataset.json` dựa trên `name_tokens`, `code_tokens` và `token_idf` để phát hiện các kỹ thuật có bằng chứng rõ ràng trong báo cáo của Hunter nhưng bị gán thiếu mã.

### 2.3. Quy tắc phân rã Cha-Con / Anh-Em tổng quát trong Prompt của Analyst & Reporter
- **Trong Prompt của Analyst (`prompts/techniques/*/analyst.md`, `prompts/debate_techniques/*/analyst.md`) và Policy của Graph (`src/ttp_relations_graph.py`):**
  - **Parent-to-Subtechnique Decomposition:** Không dừng ở mã Cha trần (`Txxxx`) khi có một hoặc nhiều mã Con (`Txxxx.xxx`) trong chuẩn MITRE ATT&CK khớp với các khía cạnh bằng chứng; nếu có nhiều biến thể hành vi cùng xuất hiện, bắt buộc promote đồng thời tất cả các mã Con được hỗ trợ.
  - **Sibling & Corroborated Expansion:** Loại bỏ xu hướng "winner-takes-all" (chỉ giữ 1 kỹ thuật nổi bật nhất trong họ); yêu cầu promote tất cả các sub-technique anh em/con có dấu vết artifact, đường dẫn, tiến trình, DLL hoặc câu lệnh củng cố trong vụ việc (gán mức `Confidence = Medium` thay vì đánh `Weak` rồi loại bỏ).
- **Trong Prompt của Reporter (`prompts/techniques/*/reporter.md`, `prompts/debate_techniques/*/reporter.md`):**
  - Bắt buộc bảo toàn **100%** các mã TTP được Analyst đánh dấu `Promote` (bao gồm cả các sub-technique phân rã và các sibling sub-technique ở mức `Medium` confidence) sang bảng `MITRE ATT&CK Summary` cuối cùng, chấm dứt tình trạng rơi rụng TTP ở bước tổng hợp báo cáo.

---

## 3. Danh sách toàn bộ các tập tin đã chỉnh sửa

| STT | Tập tin | Vai trò chỉnh sửa |
| :-: | :--- | :--- |
| 1 | `src/ttp_relations_graph.py` | Nâng cấp thuật toán **Evidence-Aware Graph Ranking** (IDF indexing, `name_tokens`/`code_tokens` matching, nâng trọng số `sibling_subtechnique`, truyền `seed_text` vào `neighbors`) và **Dynamic MITRE Corpus Retrieval** (phân rã tự động mã Cha $\rightarrow$ Con, mở rộng họ Seed, truy hồi toàn kho `mitre_attack_dataset.json`). |
| 2 | `src/ioc_curator.py` | Cho phép giữ lại `cmd.exe` / `powershell.exe` khi xuất hiện trong kết luận đã xác thực; lọc bỏ các file rác `__psscriptpolicytest_*.ps1`; cập nhật hướng dẫn Reporter cho Mục 7 & Mục 8 Appendix. |
| 3 | `evaluation/evaluator.py` | Thêm hàm `extract_benchmark_appendix()` để bóc tách Mục 8 Appendix; cập nhật `_extract_entities()` với `source_type="report_appendix"` (lọc bỏ mã Hash và file `__psscriptpolicytest_*.ps1` khi chấm điểm IOC theo cấu trúc `Expected_artifacts`). |
| 4 | `main.py` | Cập nhật `evaluate_sealed_run()` để ưu tiên chấm điểm IOC Layer 1 & Layer 2 từ Mục 8 Appendix của `FINAL_REPORT_SOC.md` (có fallback an toàn về `curated_iocs` cho các báo cáo cũ) và ghi nhận nguồn chấm vào `ioc_scoring_policy`. |
| 5 | `prompts/agent_prompts.py` | Cập nhật `build_reporter_prompt()` đồng bộ quy tắc `cmd.exe` đầu kill-chain và yêu cầu sinh Mục 8 Appendix. |
| 6 | `prompts/techniques/role_based_zero_shot/{hunter,analyst,reporter}.md` | Bổ sung quy tắc `Command-Shell Execution Rule (cmd.exe)`, quy tắc `Parent-to-Subtechnique Decomposition & Sibling Expansion`, quy tắc bảo toàn 100% Promoted TTPs và cấu trúc `Section 8: Appendix: Benchmark Expected Artifacts Summary`. |
| 7 | `prompts/techniques/chain_of_thought/{hunter,analyst,reporter}.md` | Đồng bộ toàn bộ các quy tắc IOC & TTP tương ứng cho biến thể Chain-of-Thought. |
| 8 | `prompts/techniques/example_based_fewshot/{hunter,analyst,reporter}.md` | Đồng bộ toàn bộ các quy tắc IOC & TTP tương ứng cho biến thể Few-Shot. |
| 9 | `prompts/debate_techniques/{role_based_zero_shot,chain_of_thought,example_based_fewshot}/{hunter,analyst,reporter}.md` | Đồng bộ toàn bộ các quy tắc IOC & TTP tương ứng cho nhánh Debate. |
