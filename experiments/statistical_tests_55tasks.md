# Kiểm định Thống kê Ghép đôi (`N = 55` Tác vụ Hunting) & Phương sai Nội kịch bản `S23` (`R = 3`)

## 1. Kiểm định Phi tham số trên `N = 55` Cặp Tác vụ Hunting (`5 Kịch bản × 11 Tác vụ DAG`)

| Kiểm định | Chỉ số / Biến số | So sánh (`A vs. B`) | `N` (Cặp khác 0) | Trung bình `A` vs. `B` | Thống kê (`W` / `2×2`) | Hiệu ứng (`OR` / `r_rb`) | `p_raw` | `p_Holm` | Ý nghĩa |
| :--- | :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Exact McNemar | Verified Branch Survival (`VTSR`) | `Full_ep_harness vs. L2_semantic` | 55 (`d=26`) | `0.8727` vs `0.4364` | `(23, 25; 1, 6)` | `OR = 25.0` | `8.05e-07` | **`3.22e-06`** | `p < 0.001` (***) |
| Exact McNemar | Verified Branch Survival (`VTSR`) | `Full_ep_harness vs. L1_gate` | 55 (`d=26`) | `0.8727` vs `0.4727` | `(24, 24; 2, 5)` | `OR = 12.0` | `1.05e-05` | **`3.15e-05`** | `p < 0.001` (***) |
| Paired Wilcoxon Signed-Rank | Task UCR (Unsupported Claim Rate ↓) | `Full_ep_harness vs. B0_masoc` | 55 (`55`) | `0.2105` vs `0.4589` | `W = 102.0` | `r_rb = -0.868` | `2.18e-08` | **`1.09e-07`** | `p < 0.001` (***) |
| Paired Wilcoxon Signed-Rank | Forwarded Task ICR (Irrelevant Citation Rate ↓) | `Full_ep_harness vs. B0_masoc` | 55 (`55`) | `0.0013` vs `0.5542` | `W = 0.0` | `r_rb = -1.000` | `1.11e-10` | **`7.75e-10`** | `p < 0.001` (***) |
| Paired Wilcoxon Signed-Rank | Pre-Filter Task ICR (Finding Irrelevant Citation Rate ↓) | `Full_ep_harness vs. B0_masoc` | 55 (`55`) | `0.0608` vs `0.5542` | `W = 5.0` | `r_rb = -0.994` | `1.46e-10` | **`8.75e-10`** | `p < 0.001` (***) |
| Paired Wilcoxon Signed-Rank | Forwarded SUPPORTED Claims per Task ↑ | `Full_ep_harness vs. L2_semantic` | 55 (`48`) | `13.7455` vs `4.7091` | `W = 171.5` | `r_rb = +0.708` | `1.90e-05` | **`3.80e-05`** | `p < 0.001` (***) |
| Paired Wilcoxon Signed-Rank | Forwarded SUPPORTED Claims per Task ↑ | `Full_ep_harness vs. L1_gate` | 55 (`48`) | `13.7455` vs `6.2364` | `W = 238.5` | `r_rb = +0.594` | `0.0003` | **`0.0003`** | `p < 0.001` (***) |

## 2. Trạng thái Thực nghiệm Phương sai Nội kịch bản `var3_S23` (`R = 3`)

- **Trạng thái hiện tại:** `completed_R3`
- **`B0_masoc`:** Đã hoàn thành `3/3` lần chạy.
- **`Full_ep_harness`:** Đã hoàn thành `3/3` lần chạy.

| Chỉ số | `B0_masoc` (`μ ± σ_intra`) | `Full_ep_harness` (`μ ± σ_intra`) | `|Δ|` | `σ_pooled` | `SNR = |Δ| / σ_pooled` | `|Δ| > 2σ`? |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `f1_t` | `0.5103 ± 0.0782` | `0.5685 ± 0.0105` | `0.0582` | `0.0558` | **`1.04x`** | `False` |
| `f1_i` | `0.6845 ± 0.0516` | `0.7723 ± 0.0596` | `0.0878` | `0.0557` | **`1.58x`** | `False` |
| `sl2` | `5.6233 ± 0.6252` | `6.2967 ± 0.2434` | `0.6734` | `0.4744` | **`1.42x`** | `False` |
| `ucr_f` | `0.4948 ± 0.0507` | `0.1942 ± 0.0129` | `0.3006` | `0.0370` | **`8.13x`** | `True` |
| `icr` | `0.5240 ± 0.0372` | `0.0022 ± 0.0038` | `0.5218` | `0.0264` | **`19.73x`** | `True` |
| `ors` | `8.7641 ± 0.1441` | `8.6655 ± 0.0359` | `0.0986` | `0.1050` | **`0.94x`** | `False` |
