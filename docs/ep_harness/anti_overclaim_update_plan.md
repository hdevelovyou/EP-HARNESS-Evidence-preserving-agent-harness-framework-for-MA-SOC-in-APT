# Kế hoạch Cập nhật Chống Overclaim (Anti-Overclaim Update Plan — V2)

Tài liệu này trình bày bản **đánh giá lại toàn diện** và **chốt phương án kỹ thuật cuối cùng** để khắc phục hiện tượng **Overclaim (Precision thấp ở cả IOCs và TTPs)** sau khi phản biện lại 4 đề xuất ban đầu dựa trên các yêu cầu cốt lõi:
1. **Không làm suy giảm Recall TTP** và không xung đột với cơ chế phân rã Cha–Con / mở rộng Anh–Em (`Parent-to-Child & Sibling Expansion`) đã xây dựng ở vòng trước.
2. **Không làm mù đồ thị** bởi việc đưa nhầm các từ khóa an ninh quan trọng vào `stopwords`.
3. **Bảo toàn 100% sản phẩm suy luận tổng quát của các tác tử** (trong báo cáo chính và các file log/audit) để phục vụ đối soát học thuật ở các công trình sau; chỉ tinh gọn riêng tầng đối sánh Benchmark (`Section 8 Appendix`).
4. **Sửa lỗi đo lường hình thức** tại `ReasoningEvaluator` để phản ánh đúng năng lực thực tế của Analyst và Reporter.

---

## Phần 1: Phản biện & Đánh giá lại 4 Đề xuất

### 1. Đánh giá lại Đề xuất 1 (Quy tắc ánh xạ TTP & Ngưỡng Promote)

#### A. Phản biện về xung đột giữa "1 TTP – 1 Atomic Action" và "Phân rã Cha–Con / Mở rộng Siblings"
- **Nhận định:** Nếu áp đặt cứng nhắc quy tắc *"Mỗi hành động/sự kiện nguyên tử chỉ được gán đúng 1 TTP"*, hệ thống **SẼ XUNG ĐỘT TRỰC TIẾP** với bản cập nhật trước ở 2 khía cạnh:
  1. Trong thực tế APT, một chuỗi lệnh đơn lẻ hoàn toàn có thể kết hợp **Trình thực thi (`T1059.001` - PowerShell)** với **Mục tiêu tấn công (`T1090.003` - Tor Proxy hoặc `T1003.001` - LSASS Dump)**, hoặc một kịch bản thu thập có thể chạm tới nhiều kho thông tin xác thực anh em (`T1003.001`, `T1003.003`, `T1003.008`). Nếu ép "1 sự kiện – 1 TTP", Analyst sẽ quay lại thói quen **"winner-takes-all"** (chỉ giữ 1 mã rõ nhất và vứt bỏ các mã đi kèm).
  2. Tương tự, việc **siết ngưỡng Promote toàn cục** và **cắt giảm phạm vi quét đồ thị (`max_neighbors_per_seed` từ 12 xuống 5)** là **RỦI RO CAO VỀ RECALL**: Khi đối chiếu `extracted_scenarios/scenario_manifest.csv`, có những kịch bản chỉ có 2–14 TTPs (như `S02`, `S23`), nhưng có những kịch bản APT lớn chứa từ **38 đến 88 TTPs** (như `S16` = 38 TTPs, `S07` = 73 TTPs, `S28` = 75 TTPs, `S35` = 88 TTPs). Nếu thu hẹp phạm vi quét hoặc siết ngưỡng Promote quá chặt, độ phủ (Recall) trên các kịch bản lớn sẽ sụt giảm nghiêm trọng.

#### B. Điều chỉnh lại hướng giải quyết cho Đề xuất 1 (An toàn cho Recall, diệt đúng gốc Overclaim)
- **HỦY BỎ** ý định giảm `max_neighbors_per_seed` (giữ nguyên `12`) và **HỦY BỎ** việc siết ngưỡng Promote đối với các `sibling_subtechnique` / `parent_to_subtechnique` (giữ nguyên cơ chế `Promote` với mức `Medium` confidence cho các sub-technique có dấu vết củng cố).
- **THAY THẾ** quy tắc cứng "1 TTP – 1 Action" bằng **2 quy tắc phân định ngữ nghĩa chuẩn MITRE (Semantic Precision Rules)** không làm ảnh hưởng tới Siblings:
  1. **Quy tắc Gộp bước chuẩn bị cơ học (Mechanical Prerequisite Subsumption):** Cho phép gán nhiều TTP nếu một chuỗi lệnh thực sự thực hiện nhiều kỹ thuật độc lập (ví dụ `Interpreter T1059.*` + `Payload Technique`), **NHƯNG** không được tách các thao tác cấu hình phụ trợ vốn chỉ phục vụ cơ học để kích hoạt ngay kỹ thuật chính trong cùng câu lệnh thành các TTP Persistence/Staging sai lệch bản chất (ví dụ: đặt biến môi trường thường trong `HKCU\Environment` không phải là `T1547.001 Registry Run Keys`; bật service có sẵn của Windows để nó load DLL bị hijack trong `System32` là một phần của `T1574.001`, không phải tạo/sửa binary dịch vụ độc hại `T1543.003`).
  2. **Quy tắc Phân biệt Ranh giới Tiểu kỹ thuật hay nhầm lẫn (Exact Sub-technique Boundary Check) & Lọc Khung khởi tạo (Harness Scaffolding):**
     - Yêu cầu đối chiếu đúng định nghĩa biên của MITRE trước khi chốt mã: ví dụ phân biệt rõ `T1574.001` (*DLL Search Order Hijacking* — thả/đổi tên DLL vào thư mục tìm kiếm hệ thống như `System32` để tiến trình chuẩn của OS tự nạp) với `T1574.002` (*DLL Side-Loading* — thực thi một binary hợp pháp đi kèm DLL độc hại đặt chung thư mục ngoài); phân biệt `T1069.001` (*Local Groups* — `net localgroup`) với `T1087.001` (*Local Account* — `net user`).
     - Không gán `T1027.004` (*Compile After Delivery*) cho hành vi trình biên dịch `csc.exe` tự sinh DLL tạm trong `%TEMP%` khi nạp module PowerShell `Add-Type` / `AtomicTestHarnesses`, và không gán `T1105` đơn thuần cho câu lệnh tải file mẫu đầu vào từ `github.com` trước khi chạy bài test kỹ thuật chính (trừ khi có hoạt động truyền tải công cụ C2 thực sự).

---

### 2. Đánh giá lại Đề xuất 2 (Rà soát nghiêm ngặt danh sách `stopwords` trong `TTPRelationsGraph`)

#### A. Rà soát an toàn từ khóa (Audit từng từ)
Nếu đưa bừa toàn bộ tên trường của Windows/Sysmon vào `stopwords`, hệ thống **CHẮC CHẮN SẼ BỊ MÙ** trước nhiều kỹ thuật tấn công quan trọng. Bảng phân loại kiểm định dưới đây tách bạch rõ nhóm **An toàn để chặn** và nhóm **Cấm tuyệt đối đưa vào `stopwords`**:

| Phân nhóm | Danh sách từ khóa | Lý do kỹ thuật | Quyết định |
| :--- | :--- | :--- | :---: |
| **Nhóm 1: Từ khóa nguy hiểm / Mang ngữ nghĩa kỹ thuật tấn công** | `dll`, `sys`, `xml`, `ps1`, `path`, `paths`, `system32`, `appdata`, `roaming`, `temp`, `local`, `domain`, `account`, `group`, `services`, `security`, `policy`, `tools`, `sysmon`, `parent`, `child`, `pid`, `spawned`, `registry`, `scheduled` | - Chặn `dll` làm mù `T1574.001/.002`, `T1055.001`, `T1218.011`.<br>- Chặn `local`/`account`/`services` làm mù `T1087.001`, `T1069.001`, `T1543.003`.<br>- Chặn `tools`/`sysmon`/`policy` làm mù `T1562.001`, `T1484.001`.<br>- Chặn `parent`/`pid` làm mất 2/3 tên kỹ thuật `T1134.004 (Parent PID Spoofing)` nếu kịch bản thật có kỹ thuật này! | **GIỮ NGUYÊN 100%<br>(CẤM đưa vào `stopwords`)** |
| **Nhóm 2: Từ khóa siêu dữ liệu thuần túy (Pure Schema / Report Meta-words)** | `guid`, `processguid`, `parentprocessguid`, `logonguid`, `logonid`, `eventid`, `eventrecordid`, `utctime`, `timestamp`, `cmdline`, `verdict`, `rationale`, `confidence`, `high`, `medium`, `low`, `attacker`, `benign`, `suspicious`, `malicious`, `unknown`, `confirmed`, `inferred`, `exe`, `txt` | Đây thuần túy là tên cột JSON của Wazuh/Sysmon hoặc nhãn định dạng văn bản báo cáo của Hunter; **không có bất kỳ kỹ thuật MITRE ATT&CK nào** dùng các từ này làm dấu hiệu hành vi. | **ĐƯA VÀO `stopwords`** |

#### B. Cơ chế thay thế thông minh hơn việc nhồi `stopwords`: "Quy tắc Neo Từ khóa Đỉnh IDF (`Peak-IDF Concept Anchor`)"
Tại sao ở lần chạy trước `dynamic_mitre_corpus` (tầng quét toàn kho không cần Seed) lại bắt nhầm `T1134.004 (Parent PID Spoofing)` dù chúng ta không muốn xóa chữ `parent` và `pid`?
- Vì trong tiêu đề *"Parent PID Spoofing"*, hai từ `"parent"` và `"pid"` có IDF thấp (xuất hiện ở mọi log Sysmon), còn từ **`"spoofing"`** mới là **từ khóa đỉnh có IDF cao nhất (`max-IDF token`)** quyết định bản chất kỹ thuật!
- **Giải pháp thuật toán:** Giữ nguyên `"parent"` và `"pid"` ngoài `stopwords`, nhưng ở tầng 3 (`dynamic_mitre_corpus` — quét không mồi), yêu cầu ứng viên muốn được vớt ra khỏi kho MITRE **bắt buộc phải khớp từ khóa có IDF cao nhất trong `name_tokens` của nó** (ví dụ phải có chữ `"spoofing"` mới được gợi ý *Parent PID Spoofing*, phải có chữ `"hijacking"` hoặc `code_token` đặc tả mới được gợi ý *DLL Hijacking*).
$\Rightarrow$ Cách này **không làm mất bất kỳ từ khóa bằng chứng nào**, nhưng chặn đứng 100% việc sinh giả thuyết rác do trùng ngẫu nhiên các danh từ chung!

---

### 3. Đánh giá lại Đề xuất 3 (Tinh gọn Phụ lục 8 nhưng Bảo toàn 100% Sản phẩm Suy luận của Tác tử)

Hoàn toàn thống nhất với nguyên tắc của mày: **tính tổng quát và toàn bộ sản phẩm suy luận của hệ thống tác tử phải được giữ nguyên vẹn** để phục vụ đối soát và nghiên cứu nối tiếp.

Do đó, kiến trúc lưu trữ và hiển thị IOC sẽ được phân tách thành **2 lớp độc lập (Dual-Layer IOC Representation)**:

1. **Lớp 1 — Sản phẩm Suy luận Đầy đủ (Full Agent Reasoning Artifacts — GIỮ NGUYÊN):**
   - Trong văn bản phân tích của `Analyst`, file `curated_iocs.json`, `ech_ledger.jsonl`, và **Mục 7 (`## 7. Indicators of Compromise`)** của `FINAL_REPORT_SOC.md`: **Giữ nguyên toàn bộ** các tiến trình, script, DLL được biên dịch/sao chép, IP nội bộ/C2 và toàn bộ mã Hash MD5/SHA1/SHA256 mà hệ thống phát hiện.
   - Chỉ bổ sung các tên miền hạ tầng lưu trữ/cập nhật hợp pháp quá hiển nhiên (`github.com`, `raw.githubusercontent.com`, `microsoft.com`, `microsoft.net`, `windowsupdate.com`) và IP DNS công cộng (`8.8.8.8`, `8.8.4.4`, `1.1.1.1`) vào `known_contextual_domains` / `contextual_ip_rules` trong `skills/default_domain_pack.json` (cùng nhóm với `mitre.org` và `virustotal.com` sẵn có) để không đánh nhãn nhầm hạ tầng công cộng là hạ tầng C2 của kẻ tấn công.
2. **Lớp 2 — Tầng Đối sánh Chuẩn Benchmark (`## 8. Appendix: Benchmark Expected Artifacts Summary` — TINH GỌN CỐT LÕI):**
   - Chỉ áp dụng quy tắc chắt lọc **Headline Artifacts** riêng cho Mục 8 Appendix ở cuối báo cáo (nơi `SOCEvaluator` đọc để chấm điểm đối sánh với cột `Expected_artifacts` của `scenario_manifest.csv`):
     - **`proc:`** Chỉ tóm tắt các tiến trình đóng vai trò hạt nhân của kịch bản (thường từ 2–4 tiến trình trong các kịch bản chuẩn, và co giãn tự nhiên theo số công cụ tấn công thực tế): gồm shell khởi phát kill-chain (`cmd.exe`, `powershell.exe`) và các công cụ khai thác/tấn công độc lập (`xordump.exe`, `procdump.exe`, `mimikatz.exe`...). Không đưa vào Phụ lục 8 các tiện ích hệ thống phụ trợ được gọi làm lệnh con (`csc.exe`, `xcopy.exe`, `net1.exe`) hay tiến trình giám sát/log agent của lab (`wazuh-agent.exe`, `splunkd.exe`).
     - **`file:`** Chỉ tóm tắt các tệp payload đích, tài liệu độc hại, bản dump thông tin xác thực hoặc thư mục đích cuối cùng (`art.jse`, `*.dmp`, `C:\inetpub\wwwroot`...). Không đưa vào Phụ lục 8 các file DLL hệ thống gốc của Windows bị copy (`amsi.dll`), các file `.dll` biên dịch tạm tên ngẫu nhiên trong `%TEMP%` của `csc.exe`, và các script khung giả lập nền (`Emulate-Administrator-Tasks.ps1`).
     - **`net:`** Chỉ ghi nhận địa chỉ C2 hoặc giao thức/cổng kết nối chính (loại bỏ `github.com`, `raw.githubusercontent.com`, `8.8.8.8`).

---

### 4. Đánh giá lại Đề xuất 4 (Chuẩn hóa bộ đếm TTP của Analyst tại `ReasoningEvaluator`)

- **Xác nhận:** Chốt thực hiện 100% như thống nhất.
- **Chi tiết kỹ thuật:** Trong `evaluation/reasoning_evaluator.py`, bổ sung hàm `_extract_promoted_analyst_ttps(analyst_text)` dùng riêng cho việc đo `analyst_ttp_count` và `ttp_fidelity_to_analyst`:
  - Loại bỏ các dòng trong bảng `TTP Hypothesis Promotion Table` có chứa phán quyết `Reject` hoặc `Weak` trước khi quét regex `T\d{4}(?:\.\d{3})?`.
  - Không can thiệp vào bất kỳ logic runtime nào của tác tử hay bộ chấm điểm Layer 2 (`SOCEvaluator`).

---

## Phần 2: Tổng hợp Danh mục Chỉnh sửa Cuối cùng (Chờ phê duyệt triển khai)

Khi mày duyệt kế hoạch này, các tập tin sẽ được cập nhật chính xác theo bảng dưới đây:

| STT | Tập tin dự kiến cập nhật | Nội dung thay đổi cụ thể | Rủi ro giảm Recall / Mất dữ liệu suy luận |
| :-: | :--- | :--- | :---: |
| 1 | `skills/default_domain_pack.json` | Chỉ bổ sung thêm các domain hạ tầng công cộng hiển nhiên (`github.com`, `raw.githubusercontent.com`, `microsoft.com`, `microsoft.net`, `windowsupdate.com`) vào `known_contextual_domains` và DNS công cộng (`8.8.8.8`, `8.8.4.4`, `1.1.1.1`) vào `contextual_ip_rules`. **Tuyệt đối không thêm rule TTP theo kịch bản.** | **Không** |
| 2 | `src/ttp_relations_graph.py` | - Chỉ bổ sung **Nhóm 2 (22 từ siêu dữ liệu JSON/báo cáo an toàn tuyệt đối)** vào `stopwords`; bảo toàn 100% các từ khóa an ninh (như `dll`, `parent`, `pid`, `local`, `services`, `account`, `path`...).<br>- Thêm điều kiện **Neo Từ khóa Đỉnh IDF (`Peak-IDF Concept Anchor`)** cho tầng 3 (`dynamic_mitre_corpus`) để chặn sinh giả thuyết rác không mồi.<br>- Giữ nguyên `max_neighbors_per_seed = 12` và trọng số `sibling_subtechnique` để bảo toàn Recall. | **Không** |
| 3 | `prompts/techniques/*/{hunter,analyst}.md` & `prompts/debate_techniques/*/{hunter,analyst}.md` | - Giữ nguyên quy tắc phân rã Cha–Con & mở rộng Siblings.<br>- Bổ sung quy tắc **Mechanical Prerequisite Subsumption** (không tách lệnh phụ trợ cơ học thành TTP Persistence/Service giả), **Sub-technique Boundary Precision** (phân biệt chính xác các cặp dễ nhầm như `.001` vs `.002`) và lọc nhiễu trình biên dịch tạm `csc.exe` của `Add-Type`. | **Không** |
| 4 | `prompts/techniques/*/reporter.md`, `prompts/debate_techniques/*/reporter.md` & `prompts/agent_prompts.py` | - Giữ nguyên **Mục 7 (`Indicators of Compromise`)** chứa đầy đủ sản phẩm suy luận của tác tử.<br>- Tinh chỉnh hướng dẫn cho **Mục 8 (`Appendix: Benchmark Expected Artifacts Summary`)** chỉ tóm tắt các **Headline Artifacts** cốt lõi (loại bỏ trình biên dịch phụ `csc.exe`, tiện ích con, agent giám sát lab `wazuh-agent.exe`/`splunkd.exe`, và DLL tạm). | **Không** (Toàn bộ IOC chi tiết vẫn nằm nguyên ở Mục 7 & `curated_iocs.json`) |
| 5 | `evaluation/evaluator.py` | Đồng bộ lọc bỏ các domain/IP công cộng trong `known_contextual_domains` / DNS công cộng khi chấm điểm `report_appendix`. | **Không** |
| 6 | `evaluation/reasoning_evaluator.py` | Lọc bỏ các dòng mang nhãn `Reject` / `Weak` trong bảng Promotion Table khi đếm `analyst_ttp_count` và tính `ttp_fidelity_to_analyst`. | **Không** |
