use anyhow::{Result, bail};

const SELFHOST: &str = "selfhost";
const HOSTED_PROFILES: [&str; 3] = ["local", "qa", "prod"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Edition {
    Platform,
    SelfHosted,
}

impl Edition {
    pub const BUILT: Edition = if cfg!(feature = "platform") {
        Edition::Platform
    } else {
        Edition::SelfHosted
    };

    pub fn as_str(self) -> &'static str {
        match self {
            Edition::Platform => "platform",
            Edition::SelfHosted => "selfhost",
        }
    }

    pub fn ensure_profiles_allowed(self, profiles: &str) -> Result<()> {
        if self == Edition::Platform || runs_as_selfhost_only(profiles) {
            return Ok(());
        }
        bail!(
            "SPRING_PROFILES_ACTIVE is '{profiles}', but this self-hosted build of Sovrain runs only with \
             SPRING_PROFILES_ACTIVE=selfhost"
        )
    }
}

fn runs_as_selfhost_only(profiles: &str) -> bool {
    let active: Vec<&str> = profiles.split(',').map(str::trim).collect();
    let selfhost = active.contains(&SELFHOST);
    let hosted = active.iter().any(|profile| HOSTED_PROFILES.contains(profile));
    matches!((selfhost, hosted), (true, false))
}

#[cfg(test)]
mod tests {
    use super::Edition;

    #[test]
    fn should_build_the_platform_edition_only_with_the_platform_feature() {
        // given
        let platform_feature = cfg!(feature = "platform");
        // when
        let built = Edition::BUILT;
        // then
        assert_eq!(built == Edition::Platform, platform_feature);
    }

    #[test]
    fn should_name_each_edition_for_the_startup_log() {
        // given
        let editions = [Edition::Platform, Edition::SelfHosted];
        // when
        let names = editions.map(Edition::as_str);
        // then
        assert_eq!(names, ["platform", "selfhost"]);
    }

    #[test]
    fn should_refuse_every_profile_but_selfhost_in_the_self_hosted_edition() {
        // given
        let profiles = [
            "",
            " ",
            "local",
            "qa",
            "prod",
            "selfhost,local",
            "qa, selfhost",
            "selfhost,prod",
            "Selfhost",
        ];
        // when
        let refused: Vec<&str> = profiles
            .into_iter()
            .filter(|profiles| Edition::SelfHosted.ensure_profiles_allowed(profiles).is_err())
            .collect();
        // then
        assert_eq!(refused, profiles);
    }

    #[test]
    fn should_start_the_self_hosted_edition_with_the_selfhost_profile() {
        // given
        let profiles = ["selfhost", " selfhost ", "selfhost,", "selfhost,metrics"];
        // when
        let allowed: Vec<&str> = profiles
            .into_iter()
            .filter(|profiles| Edition::SelfHosted.ensure_profiles_allowed(profiles).is_ok())
            .collect();
        // then
        assert_eq!(allowed, profiles);
    }

    #[test]
    fn should_start_the_platform_edition_with_any_profile() {
        // given
        let profiles = ["", "local", "qa", "prod", "selfhost", "selfhost,local"];
        // when
        let allowed: Vec<&str> = profiles
            .into_iter()
            .filter(|profiles| Edition::Platform.ensure_profiles_allowed(profiles).is_ok())
            .collect();
        // then
        assert_eq!(allowed, profiles);
    }

    #[test]
    fn should_name_the_profile_found_and_the_one_to_set_when_refusing() {
        // given
        let profiles = "prod";
        // when
        let refusal = Edition::SelfHosted
            .ensure_profiles_allowed(profiles)
            .unwrap_err()
            .to_string();
        // then
        assert_eq!(
            refusal,
            "SPRING_PROFILES_ACTIVE is 'prod', but this self-hosted build of Sovrain runs only with \
             SPRING_PROFILES_ACTIVE=selfhost"
        );
    }
}
