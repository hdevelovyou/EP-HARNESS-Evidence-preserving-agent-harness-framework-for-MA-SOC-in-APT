# Tổng hợp Bảng Số liệu Thực nghiệm (`pilot5_S23`)

- **Số runs hoàn thành:** `5` | **Kịch bản:** `S23`

## 0. Kiểm tra Vùng Chấm điểm (Metric Scope Audit)

| Scenario | Config | `appendix_detected` | `ioc_source` | `ttp_source` | `seed_accountability` | `unsup_ttp_add` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `S23` | `B0_masoc` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S23` | `B1_structured_capsule` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S23` | `L1_gate` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9130 | 0.0000 |
| `S23` | `L2_semantic` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S23` | `Full_ep_harness` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |

## 1. BẢNG RQ1 — Hiệu năng Tái dựng TTP & IOC

| Config | P_TTP ↑ | R_TTP ↑ | F1_TTP ↑ | J_TTP ↑ | P_IOC ↑ | R_IOC ↑ | F1_IOC ↑ | S_L2 (/10) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | 0.2727 | 0.4286 | 0.3333 | 0.2000 | 0.5556 | 1.0000 | 0.7143 | 4.48 |
| `B1_structured_capsule` | 0.3462 | 0.6429 | 0.4500 | 0.2903 | 0.3846 | 1.0000 | 0.5556 | 4.82 |
| `L1_gate` | 0.4444 | 0.5714 | 0.5000 | 0.3333 | 0.5000 | 1.0000 | 0.6667 | 5.50 |
| `L2_semantic` | 0.3636 | 0.5714 | 0.4444 | 0.2857 | 0.5556 | 1.0000 | 0.7143 | 5.25 |
| `Full_ep_harness` | 0.3500 | 0.5000 | 0.4118 | 0.2593 | 0.5000 | 1.0000 | 0.6667 | 4.88 |

## 2. BẢNG RQ2 — Bảo toàn Bằng chứng & Chống Trôi dạt qua Handoff

| Config | UCR_find ↓ | UCR_fwd ↓ | UCR_ana ↓ | UCR_rep ↓ | ERV_find ↑ | PC_rep ↑ | ICR_find ↓ | F_TTP ↑ | ORS (/10) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | 0.5653 | 0.5653 | 0.5480 | 0.3615 | 1.0000 | 1.0000 | 0.5440 | 1.0000 | 8.7672 |
| `B1_structured_capsule` | 0.3125 | 0.3028 | 0.3333 | 0.4557 | 1.0000 | 1.0000 | 0.0799 | 1.0000 | 8.5783 |
| `L1_gate` | 0.3242 | 0.2381 | 0.3333 | 0.2975 | 1.0000 | 1.0000 | 0.0678 | 1.0000 | 8.1966 |
| `L2_semantic` | 0.3503 | 0.3412 | 0.1250 | 0.3636 | 1.0000 | 1.0000 | 0.0704 | 1.0000 | 8.2687 |
| `Full_ep_harness` | 0.3018 | 0.2985 | — | 0.3485 | 1.0000 | 1.0000 | 0.0072 | 1.0000 | 8.5915 |

## 3. BẢNG RQ3 — Hiệu quả Điều phối Thích ứng, Trung thực Suy luận & Độ Ổn định Xuyên Kịch bản

| Config | CGAR ↑ *(Capsule Accept)* | VTSR ↑ *(Task Survival)* | IRFI ↑ *(Reasoning Faithfulness)* | LLM Calls ↓ | Tokens (M) ↓ | η_reason (ORS/1M Tok) ↑ | η_L2 (S_L2/1M Tok) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | — | 1.0000 | 1.0000 | 87 | 3.000 | 2.922 | 1.493 |
| `B1_structured_capsule` | 0.2083 | 0.9091 | 1.0000 | 84 | 2.915 | 2.943 | 1.653 |
| `L1_gate` | 0.3462 | 0.3636 | 0.9710 | 123 | 4.259 | 1.925 | 1.291 |
| `L2_semantic` | 0.3793 | 0.4545 | 1.0000 | 132 | 4.489 | 1.842 | 1.170 |
| `Full_ep_harness` | 0.6944 | 0.8182 | 1.0000 | 102 | 2.965 | 2.898 | 1.646 |
