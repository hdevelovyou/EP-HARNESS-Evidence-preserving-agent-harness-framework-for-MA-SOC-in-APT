# Tổng hợp Bảng Số liệu Thực nghiệm (`pilot5_S23`)

- **Số runs hoàn thành:** `5` | **Kịch bản:** `S23`

## 0. Kiểm tra Vùng Chấm điểm (Metric Scope Audit)

| Scenario | Config | `appendix_detected` | `ioc_source` | `ttp_source` | `seed_accountability` | `unsup_ttp_add` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `S23` | `B0_masoc` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S23` | `B1_structured_capsule` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S23` | `L1_gate` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S23` | `L2_semantic` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S23` | `Full_ep_harness` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9714 | 0.0000 |

## 1. BẢNG RQ1 — Hiệu năng Tái dựng TTP & IOC

| Config | P_TTP ↑ | R_TTP ↑ | F1_TTP ↑ | J_TTP ↑ | P_IOC ↑ | R_IOC ↑ | F1_IOC ↑ | S_L2 (/10) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | 0.3810 | 0.5714 | 0.4571 | 0.2963 | 0.5556 | 1.0000 | 0.7143 | 5.34 |
| `B1_structured_capsule` | 0.3333 | 0.6429 | 0.4390 | 0.2812 | 0.5000 | 1.0000 | 0.6667 | 5.07 |
| `L1_gate` | 0.3750 | 0.4286 | 0.4000 | 0.2500 | 0.5000 | 1.0000 | 0.6667 | 4.80 |
| `L2_semantic` | 0.3684 | 0.5000 | 0.4242 | 0.2692 | 0.4545 | 1.0000 | 0.6250 | 4.84 |
| `Full_ep_harness` | 0.5000 | 0.6429 | 0.5625 | 0.3913 | 0.6250 | 1.0000 | 0.7692 | 6.25 |

## 2. BẢNG RQ2 — Bảo toàn Bằng chứng & Chống Trôi dạt qua Handoff

| Config | UCR_find ↓ | UCR_fwd ↓ | UCR_ana ↓ | UCR_rep ↓ | ERV_find ↑ | PC_rep ↑ | ICR_find ↓ | F_TTP ↑ | ORS (/10) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | 0.5404 | 0.5404 | 0.5597 | 0.3835 | 1.0000 | 1.0000 | 0.5608 | 1.0000 | 8.9044 |
| `B1_structured_capsule` | 0.3256 | 0.3256 | 0.3500 | 0.3456 | 0.9476 | 1.0000 | 0.0203 | 1.0000 | 8.6401 |
| `L1_gate` | 0.3204 | 0.3077 | 0.1250 | 0.2143 | 0.9385 | 1.0000 | 0.0965 | 1.0000 | 8.2234 |
| `L2_semantic` | 0.3491 | 0.2742 | 0.2500 | 0.2891 | 0.9182 | 1.0000 | 0.0764 | 1.0000 | 8.2447 |
| `Full_ep_harness` | 0.1961 | 0.1961 | 0.2222 | 0.3415 | 1.0000 | 1.0000 | 0.0065 | 1.0000 | 8.6964 |

## 3. BẢNG RQ3 — Hiệu quả Điều phối Thích ứng, Trung thực Suy luận & Độ Ổn định Xuyên Kịch bản

| Config | CGAR ↑ *(Capsule Accept)* | VTSR ↑ *(Task Survival)* | IRFI ↑ *(Reasoning Faithfulness)* | LLM Calls ↓ | Tokens (M) ↓ | η_reason (ORS/1M Tok) ↑ | η_L2 (S_L2/1M Tok) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | — | 1.0000 | 1.0000 | 79 | 2.362 | 3.770 | 2.261 |
| `B1_structured_capsule` | 0.3200 | 1.0000 | 1.0000 | 84 | 2.574 | 3.356 | 1.969 |
| `L1_gate` | 0.2963 | 0.3636 | 1.0000 | 126 | 3.845 | 2.139 | 1.248 |
| `L2_semantic` | 0.4000 | 0.3636 | 1.0000 | 119 | 3.475 | 2.373 | 1.393 |
| `Full_ep_harness` | 0.7250 | 1.0000 | 0.9905 | 100 | 2.490 | 3.492 | 2.510 |
