//! Whether one rule makes another pointless, from the rules alone.
//!
//! Used for hints only; nothing is compiled from it. The answer is "yes"
//! only when it holds for every device there is or could be, so a rule that
//! is merely redundant today is not reported.

use crate::{Action, Ipv4Net, Rule, Selector};

fn inside(a: &Ipv4Net, b: &Ipv4Net) -> bool {
    // the default route stands for the public internet only
    a == b || (a.prefix_len() > 0 && a.contains(b.addr()) && a.contains(b.last()))
}

impl Rule {
    /// Whether every connection `other` matches also matches this rule,
    /// whatever the devices. Neither rule's schedule is known here; the
    /// caller leaves out rules that do not always apply.
    pub fn covers(&self, other: &Rule) -> bool {
        let conditional = self.until.is_some()
            || !self.require_posture.is_empty()
            || self.for_user.is_some()
            || self.min_health.is_some()
            || self.src_when.is_some()
            || self.dst_when.is_some();
        if conditional
            || !(self.network.is_none() || self.network == other.network)
            || (other.remediation && self.action == Action::Allow && !self.remediation)
        {
            return false;
        }
        let one = |have: &Selector, want: &Selector| match (have, want) {
            // a network's rules match routes scoped to it, global rules any
            (Selector::Net(a), Selector::Net(b)) => self.network == other.network && inside(a, b),
            (_, Selector::Net(_)) | (Selector::Net(_), _) => false,
            (Selector::Any, _) => true,
            // a network's rules match its members only
            (Selector::Network(n), _) if other.network.as_ref() == Some(n) => true,
            (a, b) => a == b,
        };
        let side = |have: &[Selector], want: &[Selector]| {
            !want.is_empty() && want.iter().all(|w| have.iter().any(|h| one(h, w)))
        };
        if self.action == Action::Isolate {
            // both directions and every port, between devices
            return (side(&self.src, &other.src) && side(&self.dst, &other.dst))
                || (side(&self.dst, &other.src) && side(&self.src, &other.dst));
        }
        other.action != Action::Isolate
            && side(&self.src, &other.src)
            && side(&self.dst, &other.dst)
            && !other.ports.is_empty()
            && other
                .ports
                .iter()
                .all(|p| self.ports.iter().any(|q| q.covers(p)))
    }
}

#[cfg(test)]
mod tests {
    use crate::{Action, Rule, When};

    fn rule(network: Option<&str>, src: &[&str], dst: &[&str], ports: &[&str]) -> Rule {
        let sel = |v: &[&str]| v.iter().map(|s| s.parse().unwrap()).collect();
        let mut r = Rule::allow(
            "r",
            sel(src),
            sel(dst),
            ports.iter().map(|p| p.parse().unwrap()).collect(),
        );
        r.network = network.map(Into::into);
        r
    }

    #[test]
    fn wider_rules_cover_narrower_ones() {
        const N: &str = "00000000000000aa";
        let ssh = rule(None, &["tag:it"], &["tag:srv"], &["tcp:22"]);
        assert!(rule(None, &["*"], &["*"], &["any"]).covers(&ssh));
        assert!(rule(None, &["tag:it", "tag:x"], &["tag:srv"], &["tcp:20-30"]).covers(&ssh));
        assert!(!rule(None, &["tag:it"], &["tag:srv"], &["tcp:80"]).covers(&ssh));
        assert!(!rule(None, &["tag:x"], &["*"], &["any"]).covers(&ssh));
        // sections: a network's rule never covers a global one
        let members = rule(Some(N), &["network:00000000000000aa"], &["*"], &["any"]);
        assert!(!members.covers(&ssh));
        let inner = rule(Some(N), &["tag:it"], &["tag:srv"], &["tcp:22"]);
        assert!(members.covers(&inner));
        assert!(rule(None, &["*"], &["*"], &["any"]).covers(&inner));
        // subnets
        let net = |c: &str| rule(None, &["*"], &[c], &["any"]);
        assert!(net("net:10.0.0.0/8").covers(&net("net:10.1.0.0/16")));
        assert!(!net("net:10.1.0.0/16").covers(&net("net:10.0.0.0/8")));
        assert!(!net("net:0.0.0.0/0").covers(&net("net:10.1.0.0/16")));
        assert!(!net("*").covers(&net("net:10.1.0.0/16")));
        // a condition may not hold, so nothing is certain
        let mut when = rule(None, &["*"], &["*"], &["any"]);
        when.src_when = Some(When::CheckedIn { within_minutes: 60 });
        assert!(!when.covers(&ssh));
        // isolation works both ways and on every port
        let mut iso = rule(None, &["tag:srv"], &["tag:it"], &["any"]);
        iso.action = Action::Isolate;
        assert!(iso.covers(&ssh));
        assert!(!rule(None, &["*"], &["*"], &["any"]).covers(&iso));
    }
}
