#![cfg(test)]

#[expect(
	dead_code,
	reason = "Only listener readiness is shared with the client API harness."
)]
mod client;

#[path = "sso/confirm.rs"]
mod confirm;
mod fixture;

#[path = "fixture/markup.rs"]
mod markup;

#[path = "fixture/plain_stub.rs"]
mod plain_stub;

#[expect(
	dead_code,
	reason = "Provider flags and the account checks serve the other SSO tests."
)]
mod sso;

use std::{
	sync::{Arc, Mutex},
	time::Duration,
};

use axum::{
	Form, Json, Router,
	extract::{Path, State},
	http::{HeaderMap, StatusCode as AxumStatusCode},
	routing::{get, post, put},
};
use reqwest::{Client, StatusCode, header::AUTHORIZATION, redirect::Policy};
use serde_json::{Value, json};
use tuwunel_core::Result;

use self::{
	client::register,
	confirm::{confirmation, press, sent_on},
	fixture::boot,
	plain_stub::{loopback, serve},
	sso::{
		authorize, complete, flag, option, parameter, provider,
		stand_in::{TokenForm, discover, userinfo},
	},
};

const IDP: &str = "keycloak-sync";
const REALM: &str = "test-realm";
const CALLBACK: &str = "_tuwunel/sso/callback";
const DESTINATION: &str = "https://client.example";
const ADMIN_CLIENT_ID: &str = "tuwunel-admin-sync";
const ADMIN_CLIENT_SECRET: &str = "admin-sync-secret";
const ADMIN_TOKEN: &str = "keycloak-admin-access-token";
const MATRIX_ADMIN_TOKEN: &str = "keycloak-sync-matrix-admin-access-token-01";

#[derive(Clone, Default)]
struct KeycloakMockState {
	issuer: String,
	admin_updates: Arc<Mutex<Vec<(String, bool)>>>,
}

fn keycloak_router(state: KeycloakMockState) -> Router {
	let realm_prefix = format!("/realms/{REALM}");
	let admin_users_path = format!("/admin/realms/{REALM}/users/{{sub}}");

	let realm_routes = Router::new()
		.route("/.well-known/openid-configuration", get(mock_discover))
		.route("/token", post(mock_token))
		.route("/userinfo", get(userinfo));

	Router::new()
		.nest(&realm_prefix, realm_routes)
		.route(&admin_users_path, put(mock_admin_update_user))
		.with_state(state)
}

async fn mock_discover(State(state): State<KeycloakMockState>) -> Json<Value> {
	discover(State(state.issuer)).await
}

async fn mock_token(
	State(state): State<KeycloakMockState>,
	Form(form): Form<TokenForm>,
) -> (AxumStatusCode, Json<Value>) {
	if form.get("grant_type").map(String::as_str) == Some("client_credentials") {
		assert_eq!(
			form.get("client_id").map(String::as_str),
			Some(ADMIN_CLIENT_ID),
			"admin token request must use admin_client_id"
		);
		assert_eq!(
			form.get("client_secret").map(String::as_str),
			Some(ADMIN_CLIENT_SECRET),
			"admin token request must use admin_client_secret"
		);

		return (
			AxumStatusCode::OK,
			Json(json!({
				"access_token": ADMIN_TOKEN,
				"token_type": "Bearer",
				"expires_in": 300,
			})),
		);
	}

	let res = sso::stand_in::token(State(state.issuer), Form(form)).await;
	(AxumStatusCode::OK, res)
}

async fn mock_admin_update_user(
	State(state): State<KeycloakMockState>,
	Path(sub): Path<String>,
	headers: HeaderMap,
	Json(payload): Json<Value>,
) -> AxumStatusCode {
	let auth = headers
		.get(AUTHORIZATION)
		.and_then(|v| v.to_str().ok())
		.unwrap_or_default();

	if auth != format!("Bearer {ADMIN_TOKEN}") {
		return AxumStatusCode::UNAUTHORIZED;
	}

	let Some(enabled) = payload.get("enabled").and_then(Value::as_bool) else {
		return AxumStatusCode::BAD_REQUEST;
	};

	state
		.admin_updates
		.lock()
		.expect("admin_updates mutex")
		.push((sub, enabled));

	AxumStatusCode::NO_CONTENT
}

/// Verifies that deactivating and reactivating an SSO-linked user via Admin API
/// forwards `{"enabled": false}` and `{"enabled": true}` to Keycloak's Admin API.
#[test]
fn keycloak_user_deactivation_and_reactivation_sync() -> Result {
	let (listener, base_issuer) = loopback()?;
	let issuer = format!("{base_issuer}/realms/{REALM}");
	let updates = Arc::new(Mutex::new(Vec::<(String, bool)>::new()));
	let mock_state = KeycloakMockState {
		issuer: issuer.clone(),
		admin_updates: Arc::clone(&updates),
	};

	let options: Vec<_> = provider(IDP, "keycloak", &issuer)
		.into_iter()
		.chain([
			flag(IDP, "sync_user_status", true),
			option(IDP, "admin_client_id", ADMIN_CLIENT_ID),
			option(IDP, "admin_client_secret", ADMIN_CLIENT_SECRET),
			"logging.enable=false".to_owned(),
		])
		.collect();

	let options = options.iter().map(String::as_str);

	boot("keycloak-user-sync", options, async move |services, base| {
		let client = Client::builder()
			.redirect(Policy::none())
			.timeout(Duration::from_secs(10))
			.build()?;

		let _stand_in = serve(services, listener, keycloak_router(mock_state))?;

		// Register a Matrix server admin to invoke Synapse Admin API endpoints.
		let admin_user = register(services, "kc-sync-admin", MATRIX_ADMIN_TOKEN).await?;
		services.admin.make_user_admin(&admin_user).await?;

		// 1. Complete SSO sign-in so the local Matrix account is linked to Keycloak `sub`.
		let keycloak_sub = "kc-uuid-1234";
		let grant = authorize(&client, base, IDP, DESTINATION).await?;
		let callback = format!("{base}/{CALLBACK}/{IDP}");
		let code = format!("{keycloak_sub}.{}", grant.nonce);

		let page = complete(&client, &callback, &grant, &code).await?;
		let form = confirmation(page, keycloak_sub).await?;
		let returned = sent_on(press(&client, &form).await?).await?;

		let login_token = parameter(&returned, "loginToken");
		let login_res: Value = client
			.post(format!("{base}/_matrix/client/v3/login"))
			.json(&json!({ "type": "m.login.token", "token": login_token }))
			.send()
			.await?
			.json()
			.await?;

		let user_id_str = login_res["user_id"]
			.as_str()
			.expect("user_id in login response");
		let user_id: tuwunel_core::ruma::OwnedUserId = user_id_str.try_into()?;

		// 2. Deactivate user via Synapse Admin API v1 -> expects Keycloak `enabled: false`.
		let deactivate_res = client
			.post(format!("{base}/_synapse/admin/v1/deactivate/{user_id}"))
			.bearer_auth(MATRIX_ADMIN_TOKEN)
			.json(&json!({ "erase": false }))
			.send()
			.await?;

		assert_eq!(
			deactivate_res.status(),
			StatusCode::OK,
			"admin deactivate endpoint succeeded"
		);
		assert!(services.users.is_deactivated(&user_id).await?, "local account deactivated");

		{
			let recorded = updates.lock().expect("admin_updates mutex");
			assert_eq!(
				recorded.as_slice(),
				&[(keycloak_sub.to_owned(), false)],
				"Keycloak user must be disabled on Matrix deactivation"
			);
		}

		// 3. Reactivate user via Synapse Admin API v2 -> expects Keycloak `enabled: true`.
		let reactivate_res = client
			.put(format!("{base}/_synapse/admin/v2/users/{user_id}"))
			.bearer_auth(MATRIX_ADMIN_TOKEN)
			.json(&json!({ "deactivated": false }))
			.send()
			.await?;

		assert_eq!(
			reactivate_res.status(),
			StatusCode::OK,
			"admin reactivate endpoint succeeded"
		);
		assert!(!services.users.is_deactivated(&user_id).await?, "local account reactivated");

		{
			let recorded = updates.lock().expect("admin_updates mutex");
			assert_eq!(
				recorded.as_slice(),
				&[(keycloak_sub.to_owned(), false), (keycloak_sub.to_owned(), true)],
				"Keycloak user must be re-enabled on Matrix reactivation"
			);
		}

		Ok(())
	})
}

