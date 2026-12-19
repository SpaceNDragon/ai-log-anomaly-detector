from typing import List
import pandas as pd
from sklearn.ensemble import IsolationForest


def _score_isolation_forest(
    agg: pd.DataFrame, feature_cols: List[str], contamination: float
) -> pd.DataFrame:
    if len(agg) < 3:
        agg["anomaly_score"] = 0.0
        agg["is_anomaly"] = False
        agg["severity"] = "Low"
        return agg

    X = agg[feature_cols].fillna(0)
    model = IsolationForest(
        n_estimators=150,
        contamination=min(max(contamination, 0.05), 0.45),
        random_state=42,
    )
    preds = model.fit_predict(X)
    raw_scores = -model.decision_function(X)

    min_s, max_s = raw_scores.min(), raw_scores.max()
    if max_s - min_s < 1e-9:
        norm_scores = pd.Series([0.0] * len(agg), index=agg.index)
    else:
        norm_scores = ((raw_scores - min_s) / (max_s - min_s) * 100).round(1)

    agg["anomaly_score"] = norm_scores
    agg["is_anomaly"] = preds == -1
    agg["severity"] = agg.apply(
        lambda r: "Critical"
        if r["is_anomaly"] and r["anomaly_score"] >= 85
        else ("High" if r["is_anomaly"] else "Normal"),
        axis=1,
    )
    return agg.sort_values("anomaly_score", ascending=False).reset_index(drop=True)


def _explain_auth_row(row: pd.Series) -> str:
    reasons = []
    if row["succeeded_after_fails"]:
        reasons.append("Possible account compromise (login succeeded after repeated failures)")
    if row["failed_logins"] >= 5:
        reasons.append(f"High failed SSH burst ({int(row['failed_logins'])} failures)")
    if row["unique_users"] >= 4:
        reasons.append(f"Password spraying / user enumeration ({int(row['unique_users'])} unique usernames)")
    if row["root_attempts"] >= 2:
        reasons.append(f"Targeted root account ({int(row['root_attempts'])} attempts)")
    if row["off_hours_ratio"] >= 0.5:
        reasons.append("Off-hours activity (22:00–06:00)")
    return "; ".join(reasons) if reasons else "Baseline normal SSH behaviour"


def _explain_nginx_row(row: pd.Series) -> str:
    reasons = []
    if row["suspicious_payloads"] > 0:
        reasons.append(f"Malicious payload/scanner signatures ({int(row['suspicious_payloads'])} hits)")
    if row["error_4xx_5xx"] >= 5 and row["error_ratio"] >= 0.6:
        reasons.append(f"High 4xx/5xx error burst ({int(row['error_4xx_5xx'])} errors)")
    if row["unique_paths"] >= 6 and row["error_ratio"] >= 0.5:
        reasons.append(f"Directory/endpoint enumeration ({int(row['unique_paths'])} unique paths)")
    if row["off_hours_ratio"] >= 0.5:
        reasons.append("Off-hours traffic (22:00–06:00)")
    return "; ".join(reasons) if reasons else "Baseline normal HTTP traffic"


def detect_log_anomalies(
    df: pd.DataFrame, log_type: str, contamination: float = 0.15
) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame()

    if log_type == "linux_auth":
        agg = (
            df.groupby("ip")
            .agg(
                total_events=("action", "count"),
                failed_logins=("is_failed", "sum"),
                invalid_user_hits=("is_invalid_user", "sum"),
                unique_users=("user", "nunique"),
                root_attempts=("is_root", "sum"),
                off_hours_ratio=("is_off_hours", "mean"),
                first_seen=("timestamp", "min"),
                last_seen=("timestamp", "max"),
            )
            .reset_index()
        )
        agg["fail_ratio"] = (agg["failed_logins"] / agg["total_events"]).round(2)
        agg["off_hours_ratio"] = agg["off_hours_ratio"].round(2)
        agg["succeeded_after_fails"] = [
            int(
                (df[(df["ip"] == ip) & (df["is_failed"] == 1)].shape[0] >= 5)
                and (df[(df["ip"] == ip) & (df["is_failed"] == 0)].shape[0] >= 1)
            )
            for ip in agg["ip"]
        ]
        features = [
            "total_events",
            "failed_logins",
            "invalid_user_hits",
            "unique_users",
            "root_attempts",
            "off_hours_ratio",
            "fail_ratio",
        ]
        scored = _score_isolation_forest(agg, features, contamination)
        scored["detection_reason"] = scored.apply(_explain_auth_row, axis=1)
        return scored

    agg = (
        df.groupby("ip")
        .agg(
            total_requests=("path", "count"),
            error_4xx_5xx=("is_error", "sum"),
            suspicious_payloads=("is_suspicious_payload", "sum"),
            unique_paths=("path", "nunique"),
            off_hours_ratio=("is_off_hours", "mean"),
            first_seen=("timestamp", "min"),
            last_seen=("timestamp", "max"),
        )
        .reset_index()
    )
    agg["error_ratio"] = (agg["error_4xx_5xx"] / agg["total_requests"]).round(2)
    agg["off_hours_ratio"] = agg["off_hours_ratio"].round(2)
    features = [
        "total_requests",
        "error_4xx_5xx",
        "suspicious_payloads",
        "unique_paths",
        "off_hours_ratio",
        "error_ratio",
    ]
    scored = _score_isolation_forest(agg, features, contamination)
    scored["detection_reason"] = scored.apply(_explain_nginx_row, axis=1)
    return scored
