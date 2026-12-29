# Tổng hợp Bảng Số liệu Thực nghiệm (`pilot5_S11`)

- **Số runs hoàn thành:** `5` | **Kịch bản:** `S11`

## 0. Kiểm tra Vùng Chấm điểm (Metric Scope Audit)

| Scenario | Config | `appendix_detected` | `ioc_source` | `ttp_source` | `seed_accountability` | `unsup_ttp_add` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `S11` | `B0_masoc` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S11` | `B1_structured_capsule` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9231 | 0.0000 |
| `S11` | `L1_gate` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9667 | 0.0400 |
| `S11` | `L2_semantic` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9630 | 0.0000 |
| `S11` | `Full_ep_harness` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9245 | 0.0000 |

## 1. BẢNG RQ1 — Hiệu năng Tái dựng TTP & IOC

| Config | P_TTP ↑ | R_TTP ↑ | F1_TTP ↑ | J_TTP ↑ | P_IOC ↑ | R_IOC ↑ | F1_IOC ↑ | S_L2 (/10) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | 0.3478 | 0.4000 | 0.3721 | 0.2286 | 0.3077 | 0.6667 | 0.4211 | 3.87 |
| `B1_structured_capsule` | 0.4783 | 0.5500 | 0.5116 | 0.3438 | 0.3077 | 0.6667 | 0.4211 | 4.84 |
| `L1_gate` | 0.3600 | 0.4500 | 0.4000 | 0.2500 | 0.3636 | 0.6667 | 0.4706 | 4.21 |
| `L2_semantic` | 0.4167 | 0.5000 | 0.4545 | 0.2941 | 0.3333 | 0.6667 | 0.4444 | 4.52 |
| `Full_ep_harness` | 0.4231 | 0.5500 | 0.4783 | 0.3143 | 0.3636 | 0.6667 | 0.4706 | 4.76 |

## 2. BẢNG RQ2 — Bảo toàn Bằng chứng & Chống Trôi dạt qua Handoff

| Config | UCR_find ↓ | UCR_fwd ↓ | UCR_ana ↓ | UCR_rep ↓ | ERV_find ↑ | PC_rep ↑ | ICR_find ↓ | F_TTP ↑ | ORS (/10) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | 0.4528 | 0.4528 | 0.4502 | 0.3000 | 1.0000 | 1.0000 | 0.5808 | 1.0000 | 8.7420 |
| `B1_structured_capsule` | 0.3015 | 0.3015 | 0.3333 | 0.2759 | 0.9829 | 1.0000 | 0.0352 | 1.0000 | 8.7641 |
| `L1_gate` | 0.3077 | 0.3182 | 0.3529 | 0.2276 | 1.0000 | 1.0000 | 0.0188 | 1.0000 | 8.2763 |
| `L2_semantic` | 0.3717 | 0.1967 | 0.2632 | 0.2652 | 1.0000 | 1.0000 | 0.0108 | 1.0000 | 8.3169 |
| `Full_ep_harness` | 0.2635 | 0.2635 | 0.1579 | 0.2812 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 8.7711 |

## 3. BẢNG RQ3 — Hiệu quả Điều phối Thích ứng, Trung thực Suy luận & Độ Ổn định Xuyên Kịch bản

| Config | CGAR ↑ *(Capsule Accept)* | VTSR ↑ *(Task Survival)* | IRFI ↑ *(Reasoning Faithfulness)* | LLM Calls ↓ | Tokens (M) ↓ | η_reason (ORS/1M Tok) ↑ | η_L2 (S_L2/1M Tok) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | — | 1.0000 | 1.0000 | 80 | 3.395 | 2.575 | 1.140 |
| `B1_structured_capsule` | 0.2083 | 1.0000 | 0.9744 | 80 | 3.466 | 2.529 | 1.396 |
| `L1_gate` | 0.2963 | 0.3636 | 0.9756 | 126 | 5.465 | 1.514 | 0.770 |
| `L2_semantic` | 0.3077 | 0.3636 | 0.9877 | 119 | 5.009 | 1.660 | 0.902 |
| `Full_ep_harness` | 0.5909 | 1.0000 | 0.9748 | 99 | 3.525 | 2.488 | 1.350 |
