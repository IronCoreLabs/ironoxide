use ironoxide::prelude::*;
use jsonwebtoken::Algorithm;
use lazy_static::*;
use serde::Deserialize;
use std::{convert::TryInto, default::Default, path::PathBuf};
use uuid::Uuid;

pub const USER_PASSWORD: &str = "foo";

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Config {
    project_id: u32,
    segment_id: String,
    identity_assertion_key_id: u32,
}

lazy_static! {
    pub static ref ENV: String = match std::env::var("IRONCORE_ENV") {
        Ok(url) => match url.to_lowercase().as_ref() {
            "stage" => "-stage",
            "prod" => "-prod",
            _ => "",
        },
        _ => "-prod",
    }
    .to_string();
    pub static ref JWT_ALG: Algorithm = match std::env::var("IRONCORE_JWT_ALG") {
        Ok(alg) => match alg.to_uppercase().as_ref() {
            "ES256" => Algorithm::ES256,
            "ES384" => Algorithm::ES384,
            other => panic!("Unsupported IRONCORE_JWT_ALG '{other}'. Supported: ES256, ES384."),
        },
        _ => Algorithm::ES384,
    };
    static ref CONFIG: Config = {
        let (filename, path) = testkey("ironcore-config", "json");
        let json_config = std::fs::read_to_string(path).unwrap_or_else(|err| {
            panic!("Failed to read config file ({filename}) with error '{err}'")
        });
        serde_json::from_str(&json_config).unwrap_or_else(|err| {
            panic!("Failed to deserialize config file ({filename}) with error '{err}'")
        })
    };
}

/// Each algorithm needs its own curve, and so its own key and `identityAssertionKeyId`.
fn alg_infix() -> &'static str {
    match *JWT_ALG {
        Algorithm::ES384 => "-es384",
        _ => "-es256",
    }
}

/// Returns the filename alongside the path, for error messages.
fn testkey(stem: &str, ext: &str) -> (String, PathBuf) {
    let filename = format!("{}{}{}.{}", stem, alg_infix(), *ENV, ext);
    let mut path = std::env::current_dir().unwrap();
    path.push("tests");
    path.push("testkeys");
    path.push(&filename);
    (filename, path)
}

pub fn gen_jwt(account_id: Option<&str>) -> (Jwt, String) {
    use jsonwebtoken::{EncodingKey, Header};
    use std::time::{SystemTime, UNIX_EPOCH};
    let start = SystemTime::now();
    let iat_seconds = start
        .duration_since(UNIX_EPOCH)
        .expect("Time before epoch? Something's wrong.")
        .as_secs();
    let default_account_id = Uuid::new_v4().to_string();
    let sub = account_id.unwrap_or(&default_account_id);
    let my_claims = JwtClaims {
        sub: sub.to_string(),
        iat: iat_seconds,
        exp: iat_seconds + 120,
        pid: Some(CONFIG.project_id),
        sid: Some(CONFIG.segment_id.clone()),
        kid: Some(CONFIG.identity_assertion_key_id),
        uid: None,
        prefixed_pid: None,
        prefixed_sid: None,
        prefixed_kid: None,
        prefixed_uid: None,
    };
    let header = Header::new(*JWT_ALG);
    let (filename, path) = testkey("iak", "pem");
    let pem = std::fs::read_to_string(path)
        .unwrap_or_else(|err| panic!("Failed to read PEM file ({filename}) with error '{err}'"));
    let key = EncodingKey::from_ec_pem(pem.as_bytes()).expect("Invalid PEM file.");
    let jwt_str = jsonwebtoken::encode(&header, &my_claims, &key).expect("Failed to encode JWT.");
    let jwt = Jwt::new(&jwt_str).expect("Error creating IronCore JWT.");

    (jwt, sub.to_string())
}

/// This function is similar to init_sdk_get_user, but is more streamlined
/// by not discarding InitAndRotationCheck, not calling user_verify for each
/// user_create, and not manually unwrapping/re-wrapping the DeviceContext.
/// The intent is that this will be used in most of the tests, as those extra
/// verifications are not the goal of most tests. It also returns a result to give
/// nice error handling with `?` in the tests.
#[allow(dead_code)]
pub async fn initialize_sdk() -> Result<IronOxide, IronOxideErr> {
    init_sdk_with_config(&Default::default()).await
}

pub async fn init_sdk_with_config(config: &IronOxideConfig) -> Result<IronOxide, IronOxideErr> {
    let account_id: UserId = create_id_all_classes("").try_into()?;
    IronOxide::user_create(
        &gen_jwt(Some(account_id.id())).0,
        USER_PASSWORD,
        &UserCreateOpts::new(false),
        None,
    )
    .await?;
    let device = IronOxide::generate_new_device(
        &gen_jwt(Some(account_id.id())).0,
        USER_PASSWORD,
        &Default::default(),
        None,
    )
    .await?;
    ironoxide::initialize(&device.into(), config).await
}

#[allow(dead_code)]
pub async fn init_sdk_get_user() -> (UserId, IronOxide) {
    let (u, init_check) = init_sdk_get_init_result(false).await;
    (u, init_check.discard_check())
}

#[allow(dead_code)]
pub async fn init_sdk_get_init_result(
    user_needs_rotation: bool,
) -> (UserId, InitAndRotationCheck<IronOxide>) {
    let account_id: UserId = create_id_all_classes("").try_into().unwrap();
    IronOxide::user_create(
        &gen_jwt(Some(account_id.id())).0,
        USER_PASSWORD,
        &UserCreateOpts::new(user_needs_rotation),
        None,
    )
    .await
    .unwrap();

    let verify_resp = IronOxide::user_verify(&gen_jwt(Some(account_id.id())).0, None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&account_id, verify_resp.account_id());

    let device = IronOxide::generate_new_device(
        &gen_jwt(Some(account_id.id())).0,
        USER_PASSWORD,
        &Default::default(),
        None,
    )
    .await
    .unwrap();

    //Manually unwrap all of these types and rewrap them just to prove that we can construct the DeviceContext
    //from its raw parts as part of the exposed SDK

    let users_account_id = device.account_id().id();
    let users_segment_id = device.segment_id();
    let users_device_private_key_bytes = &device.device_private_key().as_bytes()[..];
    let users_signing_keys_bytes = &device.signing_private_key().as_bytes()[..];

    let device_init = DeviceContext::new(
        users_account_id.try_into().unwrap(),
        users_segment_id,
        users_device_private_key_bytes.try_into().unwrap(),
        users_signing_keys_bytes.try_into().unwrap(),
    );
    (
        account_id,
        ironoxide::initialize_check_rotation(&device_init, &Default::default())
            .await
            .unwrap(),
    )
}

#[allow(dead_code)]
pub async fn create_second_user() -> UserResult {
    let (jwt, _) = gen_jwt(Some(&create_id_all_classes("")));
    let create_result =
        IronOxide::user_create(&jwt, USER_PASSWORD, &Default::default(), None).await;
    assert!(create_result.is_ok());

    let verify_result = IronOxide::user_verify(&jwt, None).await;
    assert!(verify_result.is_ok());
    verify_result.unwrap().unwrap()
}

pub fn create_id_all_classes(prefix: &str) -> String {
    format!("{}{}{}", prefix, "abcABC012_.$#|@/:;=+'-", Uuid::new_v4())
}

#[allow(dead_code)]
// Use this test to print out a JWT and UUID if you need it
fn non_test_print_jwt() {
    dbg!(gen_jwt(None));
}
