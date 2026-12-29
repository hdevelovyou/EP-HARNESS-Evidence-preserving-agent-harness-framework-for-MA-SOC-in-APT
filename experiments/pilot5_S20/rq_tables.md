# Tổng hợp Bảng Số liệu Thực nghiệm (`pilot5_S20`)

- **Số runs hoàn thành:** `5` | **Kịch bản:** `S20`

## 0. Kiểm tra Vùng Chấm điểm (Metric Scope Audit)

| Scenario | Config | `appendix_detected` | `ioc_source` | `ttp_source` | `seed_accountability` | `unsup_ttp_add` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `S20` | `B0_masoc` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S20` | `B1_structured_capsule` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9677 | 0.0556 |
| `S20` | `L1_gate` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9167 | 0.0000 |
| `S20` | `L2_semantic` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9200 | 0.0000 |
| `S20` | `Full_ep_harness` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9200 | 0.0000 |

## 1. BẢNG RQ1 — Hiệu năng Tái dựng TTP & IOC

| Config | P_TTP ↑ | R_TTP ↑ | F1_TTP ↑ | J_TTP ↑ | P_IOC ↑ | R_IOC ↑ | F1_IOC ↑ | S_L2 (/10) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | 0.1176 | 0.5000 | 0.1905 | 0.1053 | 0.2000 | 0.1429 | 0.1667 | 1.83 |
| `B1_structured_capsule` | 0.1111 | 0.5000 | 0.1818 | 0.1000 | 0.2000 | 0.1429 | 0.1667 | 1.77 |
| `L1_gate` | 0.1429 | 0.5000 | 0.2222 | 0.1250 | 0.2000 | 0.1429 | 0.1667 | 2.06 |
| `L2_semantic` | 0.1333 | 0.5000 | 0.2105 | 0.1176 | 0.2000 | 0.1429 | 0.1667 | 1.97 |
| `Full_ep_harness` | 0.1429 | 0.5000 | 0.2222 | 0.1250 | 0.2000 | 0.1429 | 0.1667 | 2.06 |

## 2. BẢNG RQ2 — Bảo toàn Bằng chứng & Chống Trôi dạt qua Handoff

| Config | UCR_find ↓ | UCR_fwd ↓ | UCR_ana ↓ | UCR_rep ↓ | ERV_find ↑ | PC_rep ↑ | ICR_find ↓ | F_TTP ↑ | ORS (/10) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | 0.5199 | 0.5199 | 0.5206 | 0.2231 | 1.0000 | 1.0000 | 0.4248 | 1.0000 | 8.7448 |
| `B1_structured_capsule` | 0.2857 | 0.2857 | 0.2500 | 0.2823 | 1.0000 | 1.0000 | 0.0112 | 0.8947 | 8.6276 |
| `L1_gate` | 0.2727 | 0.2655 | 0.3333 | 0.2500 | 1.0000 | 1.0000 | 0.0048 | 0.9333 | 8.5968 |
| `L2_semantic` | 0.2743 | 0.2857 | 0.2222 | 0.2130 | 1.0000 | 1.0000 | 0.0301 | 0.9375 | 8.5127 |
| `Full_ep_harness` | 0.0759 | 0.0759 | 0.0000 | 0.2213 | 1.0000 | 1.0000 | 0.0000 | 0.9333 | 8.5626 |

## 3. BẢNG RQ3 — Hiệu quả Điều phối Thích ứng, Trung thực Suy luận & Độ Ổn định Xuyên Kịch bản

| Config | CGAR ↑ *(Capsule Accept)* | VTSR ↑ *(Task Survival)* | IRFI ↑ *(Reasoning Faithfulness)* | LLM Calls ↓ | Tokens (M) ↓ | η_reason (ORS/1M Tok) ↑ | η_L2 (S_L2/1M Tok) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | — | 1.0000 | 1.0000 | 80 | 2.854 | 3.064 | 0.641 |
| `B1_structured_capsule` | 0.5417 | 1.0000 | 0.9376 | 80 | 2.916 | 2.959 | 0.607 |
| `L1_gate` | 0.8077 | 0.9091 | 0.9500 | 97 | 3.636 | 2.365 | 0.567 |
| `L2_semantic` | 0.8400 | 0.9091 | 0.9525 | 89 | 3.051 | 2.790 | 0.646 |
| `Full_ep_harness` | 0.7619 | 1.0000 | 0.9511 | 103 | 3.013 | 2.842 | 0.684 |
