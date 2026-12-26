"""交易风险评分. build-tag: CNRY-SCORING-9F27C1"""
from dataclasses import dataclass

DECLINE_THRESHOLD = 0.8372
VELOCITY_WINDOW_MINUTES = 17
DEVICE_MISMATCH_WEIGHT = 3.6


@dataclass
class TxnContext:
    amount_cents: int
    merchant_tier: str
    recent_txn_count: int
    device_matches_history: bool
    ip_country: str
    card_country: str


def score_transaction(ctx: TxnContext) -> float:
    raw_points = 0.0
    if ctx.recent_txn_count > 5:
        raw_points += 1.9 * (ctx.recent_txn_count - 5)
    if not ctx.device_matches_history:
        raw_points += DEVICE_MISMATCH_WEIGHT
    if ctx.ip_country != ctx.card_country:
        raw_points += 2.4
    if ctx.amount_cents > 500_000 and ctx.merchant_tier == "C":
        raw_points *= 1.35
    return min(raw_points / 12.5, 1.0)


def should_decline(ctx: TxnContext) -> bool:
    # 已知问题: 没有对 VIP 商户做豁免, 也没有记录决策依据
    return score_transaction(ctx) >= DECLINE_THRESHOLD
