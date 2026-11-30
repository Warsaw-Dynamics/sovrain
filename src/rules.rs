//! The `rules!` macro: an ordered list of named checks where the first one that does not hold decides.
//! Names are stable identifiers: they appear in logs and in tests.

/// Declares a function as a chain of named rules, plus `<fn name>::RULES`, the names in order.
///
/// Refusal form: every rule must hold, the first that does not returns its error.
///
/// ```
/// use idp::rules;
///
/// #[derive(Debug, PartialEq)]
/// pub enum Refusal { Empty, TooLong }
///
/// rules! {
///     /// What a display name must satisfy.
///     pub fn display_name(name: &str, max: usize) -> Result<(), Refusal> {
///         has_text:     !name.trim().is_empty()      => Refusal::Empty,
///         within_limit: name.chars().count() <= max  => Refusal::TooLong,
///     }
/// }
///
/// assert_eq!(display_name("Ada", 10), Ok(()));
/// assert_eq!(display_name(" ", 10), Err(Refusal::Empty));
/// assert_eq!(display_name::RULES, ["has_text", "within_limit"]);
/// ```
///
/// Gate form: the first rule that does not hold returns its decision, `_` is the decision when all hold.
///
/// ```
/// use idp::rules;
///
/// #[derive(Debug, PartialEq)]
/// pub enum Gate { Login, Reauthenticate, Proceed }
///
/// rules! {
///     pub fn sso_gate(signed_in: bool, age_seconds: u64) -> Gate {
///         has_session: signed_in          => return Gate::Login,
///         is_fresh:    age_seconds < 300  => return Gate::Reauthenticate,
///         _ => Gate::Proceed,
///     }
/// }
///
/// assert_eq!(sso_gate(false, 0), Gate::Login);
/// assert_eq!(sso_gate(true, 10), Gate::Proceed);
/// assert_eq!(sso_gate::RULES, ["has_session", "is_fresh"]);
/// ```
#[macro_export]
macro_rules! rules {
    (
        $(#[$meta:meta])*
        $vis:vis fn $chain:ident ( $($args:tt)* ) -> Result<(), $refusal:ty> {
            $( $rule:ident : $holds:expr => $error:expr ),+ $(,)?
        }
    ) => {
        $(#[$meta])*
        $vis fn $chain($($args)*) -> Result<(), $refusal> {
            $(
                if !($holds) {
                    $crate::rules::log_refusal(stringify!($chain), stringify!($rule));
                    return Err($error);
                }
            )+
            Ok(())
        }
        $crate::rules!(@names $vis $chain $($rule)+);
    };
    (
        $(#[$meta:meta])*
        $vis:vis fn $chain:ident ( $($args:tt)* ) -> $decision:ty {
            $( $rule:ident : $holds:expr => return $stop:expr , )+
            _ => $pass:expr $(,)?
        }
    ) => {
        $(#[$meta])*
        $vis fn $chain($($args)*) -> $decision {
            $(
                if !($holds) {
                    $crate::rules::log_refusal(stringify!($chain), stringify!($rule));
                    return $stop;
                }
            )+
            $pass
        }
        $crate::rules!(@names $vis $chain $($rule)+);
    };
    (@names $vis:vis $chain:ident $($rule:ident)+) => {
        #[doc = concat!("Rule names of [`", stringify!($chain), "()`], in the order they are checked.")]
        #[allow(non_snake_case, dead_code)]
        $vis mod $chain {
            pub const RULES: &[&str] = &[$(stringify!($rule)),+];
        }
    };
}

/// One debug line per refused chain, so a refusal in the field names the rule that decided.
pub fn log_refusal(chain: &str, rule: &str) {
    tracing::debug!(chain, rule, "rule did not hold");
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    #[derive(Debug, PartialEq)]
    enum Refusal {
        Version,
        Issuer,
        Stale,
    }

    struct Request {
        version: &'static str,
        issuer: &'static str,
        age: u32,
    }

    rules! {
        /// A stand-in for SAML's AuthnRequest checks.
        fn authn_request(r: &Request, entity_id: &str, max_age: u32) -> Result<(), Refusal> {
            version_2_0:  r.version == "2.0"   => Refusal::Version,
            issuer_is_sp: r.issuer == entity_id => Refusal::Issuer,
            fresh:        r.age <= max_age      => Refusal::Stale,
        }
    }

    #[derive(Debug, PartialEq)]
    enum Gate {
        Login,
        SecondFactor,
        Proceed,
    }

    rules! {
        fn gate(signed_in: bool, multi_factor: bool) -> Gate {
            has_session:  signed_in    => return Gate::Login,
            multi_factor: multi_factor => return Gate::SecondFactor,
            _ => Gate::Proceed,
        }
    }

    fn request() -> Request {
        Request {
            version: "2.0",
            issuer: "sp",
            age: 10,
        }
    }

    #[test]
    fn should_pass_when_every_rule_holds() {
        // given
        let r = request();
        // when
        let verdict = authn_request(&r, "sp", 60);
        // then
        assert_eq!(verdict, Ok(()));
    }

    #[test]
    fn should_return_the_error_of_the_first_rule_that_does_not_hold() {
        // given
        let r = Request {
            version: "1.1",
            issuer: "other",
            age: 999,
        };
        // when
        let verdict = authn_request(&r, "sp", 60);
        // then
        assert_eq!(verdict, Err(Refusal::Version));
    }

    #[test]
    fn should_reach_a_later_rule_only_after_the_earlier_ones_hold() {
        // given
        let stale = Request { age: 61, ..request() };
        let foreign = Request {
            issuer: "other",
            age: 61,
            ..request()
        };
        // when
        let verdicts = (authn_request(&stale, "sp", 60), authn_request(&foreign, "sp", 60));
        // then
        assert_eq!(verdicts, (Err(Refusal::Stale), Err(Refusal::Issuer)));
    }

    #[test]
    fn should_list_rule_names_in_declaration_order() {
        // given
        let expected = ["version_2_0", "issuer_is_sp", "fresh"];
        // when
        let names = authn_request::RULES;
        // then
        assert_eq!(names, expected);
        assert_eq!(gate::RULES, ["has_session", "multi_factor"]);
    }

    #[test]
    fn should_return_the_decision_of_the_first_gate_that_does_not_hold() {
        // given
        let cases = [(false, false), (true, false), (true, true)];
        // when
        let decisions = cases.map(|(signed_in, mfa)| gate(signed_in, mfa));
        // then
        assert_eq!(decisions, [Gate::Login, Gate::SecondFactor, Gate::Proceed]);
    }

    #[test]
    fn should_not_evaluate_rules_after_the_deciding_one() {
        // given
        let evaluated = Cell::new(0);
        rules! {
            fn counted(seen: &Cell<u32>) -> Result<(), u8> {
                first:  { seen.set(seen.get() + 1); false } => 1,
                second: { seen.set(seen.get() + 1); true }  => 2,
            }
        }
        // when
        let verdict = counted(&evaluated);
        // then
        assert_eq!((verdict, evaluated.get()), (Err(1), 1));
    }
}
