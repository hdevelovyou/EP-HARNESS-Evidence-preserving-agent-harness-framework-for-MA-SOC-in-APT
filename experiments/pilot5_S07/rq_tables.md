# Tổng hợp Bảng Số liệu Thực nghiệm (`pilot5_S07`)

- **Số runs hoàn thành:** `5` | **Kịch bản:** `S07`

## 0. Kiểm tra Vùng Chấm điểm (Metric Scope Audit)

| Scenario | Config | `appendix_detected` | `ioc_source` | `ttp_source` | `seed_accountability` | `unsup_ttp_add` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `S07` | `B0_masoc` | `True` | `report_appendix` | `section_4_mitre_table` | 0.8462 | 0.0000 |
| `S07` | `B1_structured_capsule` | `True` | `report_appendix` | `section_4_mitre_table` | 0.7596 | 0.0000 |
| `S07` | `L1_gate` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S07` | `L2_semantic` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9818 | 0.0000 |
| `S07` | `Full_ep_harness` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9733 | 0.0000 |

## 1. BẢNG RQ1 — Hiệu năng Tái dựng TTP & IOC

| Config | P_TTP ↑ | R_TTP ↑ | F1_TTP ↑ | J_TTP ↑ | P_IOC ↑ | R_IOC ↑ | F1_IOC ↑ | S_L2 (/10) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | 0.6452 | 0.5405 | 0.5882 | 0.4167 | 0.2105 | 0.2857 | 0.2424 | 4.84 |
| `B1_structured_capsule` | 0.5873 | 0.5000 | 0.5401 | 0.3700 | 0.1739 | 0.2857 | 0.2162 | 4.43 |
| `L1_gate` | 0.6034 | 0.4730 | 0.5303 | 0.3608 | 0.2353 | 0.2857 | 0.2581 | 4.49 |
| `L2_semantic` | 0.5190 | 0.5541 | 0.5359 | 0.3661 | 0.1765 | 0.4286 | 0.2500 | 4.50 |
| `Full_ep_harness` | 0.6441 | 0.5135 | 0.5714 | 0.4000 | 0.1842 | 0.5000 | 0.2692 | 4.81 |

## 2. BẢNG RQ2 — Bảo toàn Bằng chứng & Chống Trôi dạt qua Handoff

| Config | UCR_find ↓ | UCR_fwd ↓ | UCR_ana ↓ | UCR_rep ↓ | ERV_find ↑ | PC_rep ↑ | ICR_find ↓ | F_TTP ↑ | ORS (/10) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | 0.4302 | 0.4302 | 0.4622 | 0.2611 | 1.0000 | 1.0000 | 0.7625 | 1.0000 | 8.6711 |
| `B1_structured_capsule` | 0.5126 | 0.5126 | 0.3859 | 0.2281 | 1.0000 | 1.0000 | 0.9376 | 0.9844 | 8.4938 |
| `L1_gate` | 0.2956 | 0.3034 | 0.2600 | 0.2326 | 1.0000 | 1.0000 | 0.3772 | 1.0000 | 8.5248 |
| `L2_semantic` | 0.7794 | 0.3929 | 0.2961 | 0.2286 | 0.9999 | 1.0000 | 0.5162 | 0.7182 | 8.2129 |
| `Full_ep_harness` | 0.2868 | 0.2857 | — | 0.2559 | 1.0000 | 1.0000 | 0.5656 | 0.7195 | 8.1137 |

## 3. BẢNG RQ3 — Hiệu quả Điều phối Thích ứng, Trung thực Suy luận & Độ Ổn định Xuyên Kịch bản

| Config | CGAR ↑ *(Capsule Accept)* | VTSR ↑ *(Task Survival)* | IRFI ↑ *(Reasoning Faithfulness)* | LLM Calls ↓ | Tokens (M) ↓ | η_reason (ORS/1M Tok) ↑ | η_L2 (S_L2/1M Tok) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | — | 1.0000 | 0.9487 | 84 | 12.505 | 0.693 | 0.387 |
| `B1_structured_capsule` | — | 1.0000 | 0.9147 | 87 | 13.629 | 0.623 | 0.325 |
| `L1_gate` | 0.2222 | 0.2727 | 1.0000 | 149 | 24.148 | 0.353 | 0.186 |
| `L2_semantic` | 0.1481 | 0.1818 | 0.9000 | 145 | 20.396 | 0.403 | 0.221 |
| `Full_ep_harness` | 0.3529 | 0.4545 | 0.8976 | 93 | 13.657 | 0.594 | 0.352 |
