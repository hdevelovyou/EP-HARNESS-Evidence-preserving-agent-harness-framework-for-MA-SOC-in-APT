# Tổng hợp Bảng Số liệu Thực nghiệm (`var3_S23`)

- **Số runs hoàn thành:** `6` | **Kịch bản:** `S23`

## 0. Kiểm tra Vùng Chấm điểm (Metric Scope Audit)

| Scenario | Config | `appendix_detected` | `ioc_source` | `ttp_source` | `seed_accountability` | `unsup_ttp_add` |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| `S23` | `B0_masoc` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S23` | `B0_masoc` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S23` | `B0_masoc` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S23` | `Full_ep_harness` | `True` | `report_appendix` | `section_4_mitre_table` | 0.9714 | 0.0000 |
| `S23` | `Full_ep_harness` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |
| `S23` | `Full_ep_harness` | `True` | `report_appendix` | `section_4_mitre_table` | 1.0000 | 0.0000 |

## 1. BẢNG RQ1 — Hiệu năng Tái dựng TTP & IOC

| Config | P_TTP ↑ | R_TTP ↑ | F1_TTP ↑ | J_TTP ↑ | P_IOC ↑ | R_IOC ↑ | F1_IOC ↑ | S_L2 (/10) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | 0.3810 | 0.5714 | 0.4571 | 0.2963 | 0.5556 | 1.0000 | 0.7143 | 5.34 |
| `B0_masoc` | 0.3750 | 0.6429 | 0.4737 | 0.3103 | 0.4545 | 1.0000 | 0.6250 | 5.19 |
| `B0_masoc` | 0.5625 | 0.6429 | 0.6000 | 0.4286 | 0.5556 | 1.0000 | 0.7143 | 6.34 |
| `Full_ep_harness` | 0.5000 | 0.6429 | 0.5625 | 0.3913 | 0.6250 | 1.0000 | 0.7692 | 6.25 |
| `Full_ep_harness` | 0.5000 | 0.6429 | 0.5625 | 0.3913 | 0.5556 | 1.0000 | 0.7143 | 6.08 |
| `Full_ep_harness` | 0.5294 | 0.6429 | 0.5806 | 0.4091 | 0.7143 | 1.0000 | 0.8333 | 6.56 |

## 2. BẢNG RQ2 — Bảo toàn Bằng chứng & Chống Trôi dạt qua Handoff

| Config | UCR_find ↓ | UCR_fwd ↓ | UCR_ana ↓ | UCR_rep ↓ | ERV_find ↑ | PC_rep ↑ | ICR_find ↓ | F_TTP ↑ | ORS (/10) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | 0.5404 | 0.5404 | 0.5597 | 0.3835 | 1.0000 | 1.0000 | 0.5608 | 1.0000 | 8.9044 |
| `B0_masoc` | 0.5037 | 0.5037 | 0.5078 | 0.3197 | 1.0000 | 1.0000 | 0.5247 | 1.0000 | 8.7716 |
| `B0_masoc` | 0.4402 | 0.4402 | 0.4630 | 0.3293 | 1.0000 | 1.0000 | 0.4865 | 1.0000 | 8.6164 |
| `Full_ep_harness` | 0.1961 | 0.1961 | 0.2222 | 0.3415 | 1.0000 | 1.0000 | 0.0065 | 1.0000 | 8.6964 |
| `Full_ep_harness` | 0.2061 | 0.2061 | 0.1333 | 0.2857 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 8.6740 |
| `Full_ep_harness` | 0.1805 | 0.1805 | 0.2143 | 0.2836 | 1.0000 | 1.0000 | 0.0000 | 1.0000 | 8.6261 |

## 3. BẢNG RQ3 — Hiệu quả Điều phối Thích ứng, Trung thực Suy luận & Độ Ổn định Xuyên Kịch bản

| Config | CGAR ↑ *(Capsule Accept)* | VTSR ↑ *(Task Survival)* | IRFI ↑ *(Reasoning Faithfulness)* | LLM Calls ↓ | Tokens (M) ↓ | η_reason (ORS/1M Tok) ↑ | η_L2 (S_L2/1M Tok) ↑ |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `B0_masoc` | — | 1.0000 | 1.0000 | 79 | 2.362 | 3.770 | 2.261 |
| `B0_masoc` | — | 1.0000 | 1.0000 | 80 | 2.333 | 3.759 | 2.224 |
| `B0_masoc` | — | 1.0000 | 0.9444 | 81 | 2.459 | 3.505 | 2.579 |
| `Full_ep_harness` | 0.7250 | 1.0000 | 0.9905 | 100 | 2.490 | 3.492 | 2.510 |
| `Full_ep_harness` | 0.7368 | 1.0000 | 0.9444 | 100 | 2.422 | 3.582 | 2.511 |
| `Full_ep_harness` | 0.8378 | 1.0000 | 1.0000 | 101 | 2.418 | 3.568 | 2.713 |
