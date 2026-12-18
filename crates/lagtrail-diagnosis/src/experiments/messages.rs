//! Fluent message ids of experiments (`locales/<lang>/comparisons.ftl`), shared by the
//! Comparisons tab (ADR 021) and the ISP report (ADR 023). Literal ids in exhaustive `match`es,
//! so `cargo xtask i18n check` sees each one (ADR 001).

use super::{Change, ConclusionId, NetworkRelation, Verdict};

/// The message id of a change's title (with `.how` and `.tests` attributes).
pub fn change(change: Change) -> &'static str {
    match change {
        Change::Baseline => "comparisons-change-baseline",
        Change::Repeat => "comparisons-change-repeat",
        Change::ToCable => "comparisons-change-to-cable",
        Change::ToWifi => "comparisons-change-to-wifi",
        Change::WifiBand => "comparisons-change-wifi-band",
        Change::SoftwareOff => "comparisons-change-software-off",
        Change::OtherDns => "comparisons-change-other-dns",
        Change::RouterRestart => "comparisons-change-router-restart",
        Change::BypassRouter => "comparisons-change-bypass-router",
        Change::OtherRouter => "comparisons-change-other-router",
        Change::OtherNetwork => "comparisons-change-other-network",
    }
}

/// The message id of a conclusion.
pub fn conclusion(id: ConclusionId) -> &'static str {
    match id {
        ConclusionId::LinkRuledOut => "comparisons-conclusion-link-ruled-out",
        ConclusionId::OnlyWifi => "comparisons-conclusion-only-wifi",
        ConclusionId::OnlyCable => "comparisons-conclusion-only-cable",
        ConclusionId::ComputerRuledOut => "comparisons-conclusion-computer-ruled-out",
        ConclusionId::FaultFollowsComputer => "comparisons-conclusion-fault-follows-computer",
        ConclusionId::OtherNetworkSaysNothing => "comparisons-conclusion-other-network",
        ConclusionId::ClearedByChange => "comparisons-conclusion-cleared-by-change",
        ConclusionId::Intermittent => "comparisons-conclusion-intermittent",
        ConclusionId::ClearedByRestart => "comparisons-conclusion-cleared-by-restart",
        ConclusionId::RestartDidNotHelp => "comparisons-conclusion-restart-did-not-help",
        ConclusionId::RouterIsCause => "comparisons-conclusion-router-is-cause",
        ConclusionId::BeyondRouter => "comparisons-conclusion-beyond-router",
        ConclusionId::RouterOrIspSession => "comparisons-conclusion-router-or-isp-session",
        ConclusionId::IfItReturns => "comparisons-conclusion-if-it-returns",
        ConclusionId::NotUsable => "comparisons-conclusion-not-usable",
        ConclusionId::NeedMoreRuns => "comparisons-conclusion-need-more-runs",
        ConclusionId::NoFault => "comparisons-conclusion-no-fault",
    }
}

/// The message id of a run's verdict.
pub fn verdict(verdict: Verdict) -> &'static str {
    match verdict {
        Verdict::Fault => "comparisons-verdict-fault",
        Verdict::Ok => "comparisons-verdict-ok",
        Verdict::NotUsable => "comparisons-verdict-not-usable",
    }
}

/// The message id of a column's network, when it is not the home network.
pub fn relation(relation: NetworkRelation) -> Option<&'static str> {
    match relation {
        NetworkRelation::Same => None,
        NetworkRelation::Different => Some("comparisons-column-different"),
        NetworkRelation::Unknown => Some("comparisons-column-unknown"),
    }
}
