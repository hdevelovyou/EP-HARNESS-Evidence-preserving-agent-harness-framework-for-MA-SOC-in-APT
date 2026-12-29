# Tổng hợp Bảng Số liệu Thực nghiệm (`pilot5_S16`)

- **Số runs hoàn thành:** `5` | **Kịch bản:** `S16`

## 0. Kiểm tra Vùng Chấm điểm (Metric Scope Audit)

| Scenario | Config | `appendix_detected` | `ioc_source` | `ttp_source` | `seed_accountability` | `unsup_ttp_add` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `S16` | `B0_masoc` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9767 | 0.0000 |
| `S16` | `B1_structured_capsule` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S16` | `L1_gate` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S16` | `L2_semantic` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9143 | 0.0000 |
| `S16` | `Full_ep_harness` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0238 |

## 1. BẢNG RQ1 — Hiệu năng Tái dựng TTP & IOC

| Config | P_TTP ↑ | R_TTP ↑ | F1_TTP ↑ | J_TTP ↑ | P_IOC ↑ | R_IOC ↑ | F1_IOC ↑ | S_L2 (/10) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | 0.3243 | 0.3158 | 0.3200 | 0.1905 | 0.1481 | 0.1379 | 0.1429 | 2.67 |
| `B1_structured_capsule` | 0.2500 | 0.2895 | 0.2683 | 0.1549 | 0.1613 | 0.1724 | 0.1667 | 2.38 |
| `L1_gate` | 0.3824 | 0.3421 | 0.3611 | 0.2203 | 0.1667 | 0.1379 | 0.1509 | 2.98 |
| `L2_semantic` | 0.2903 | 0.2368 | 0.2609 | 0.1500 | 0.1852 | 0.1724 | 0.1786 | 2.36 |
| `Full_ep_harness` | 0.3333 | 0.3684 | 0.3500 | 0.2121 | 0.2500 | 0.1379 | 0.1778 | 2.98 |

## 2. BẢNG RQ2 — Bảo toàn Bằng chứng & Chống Trôi dạt qua Handoff

| Config | UCR_find ↓ | UCR_fwd ↓ | UCR_ana ↓ | UCR_rep ↓ | ERV_find ↑ | PC_rep ↑ | ICR_find ↓ | F_TTP ↑ | ORS (/10) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | 0.3901 | 0.3901 | 0.4134 | 0.1765 | 0.9999 | 1.0000 | 0.6255 | 1.0000 | 8.6515 |
| `B1_structured_capsule` | 0.2276 | 0.2276 | 0.2000 | 0.2007 | 1.0000 | 1.0000 | 0.1242 | 0.8800 | 8.6382 |
| `L1_gate` | 0.2405 | 0.2394 | 0.2250 | 0.1686 | 1.0000 | 1.0000 | 0.0077 | 1.0000 | 8.5109 |
| `L2_semantic` | 0.2730 | 0.2234 | 0.1200 | 0.2407 | 1.0000 | 1.0000 | 0.0502 | 1.0000 | 8.2584 |
| `Full_ep_harness` | 0.3083 | 0.2522 | 0.2167 | 0.1833 | 1.0000 | 1.0000 | 0.2134 | 0.9318 | 8.7361 |

## 3. BẢNG RQ3 — Hiệu quả Điều phối Thích ứng, Trung thực Suy luận & Độ Ổn định Xuyên Kịch bản

| Config | CGAR ↑ *(Capsule Accept)* | VTSR ↑ *(Task Survival)* | IRFI ↑ *(Reasoning Faithfulness)* | LLM Calls ↓ | Tokens (M) ↓ | η_reason (ORS/1M Tok) ↑ | η_L2 (S_L2/1M Tok) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | — | 1.0000 | 0.9922 | 84 | 13.483 | 0.642 | 0.198 |
| `B1_structured_capsule` | 0.2500 | 1.0000 | 0.9600 | 87 | 14.063 | 0.614 | 0.169 |
| `L1_gate` | 0.3704 | 0.4545 | 1.0000 | 125 | 19.147 | 0.445 | 0.156 |
| `L2_semantic` | 0.2963 | 0.3636 | 0.9714 | 132 | 19.966 | 0.414 | 0.118 |
| `Full_ep_harness` | 0.5581 | 0.9091 | 0.9699 | 98 | 12.227 | 0.714 | 0.244 |
