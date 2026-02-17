use std::{env, time::{SystemTime, UNIX_EPOCH}};

use argon2::{password_hash::{rand_core::OsRng, PasswordHasher, SaltString}, Argon2, PasswordHash, PasswordVerifier};
use axum::{
    extract::{Path, Query, State}, http::StatusCode, routing::{delete, get, post}, Json, Router
};
use axum_extra::{headers::{authorization::Bearer, Authorization}, TypedHeader};
use axum_helmet::{Helmet, HelmetLayer};
//use rustrict::CensorStr;
use serde::{Deserialize, Serialize};
use sqlx::{AnyPool, Error, Row, any::{AnyPoolOptions, AnyQueryResult, AnyRow}};
use tower_http::cors::CorsLayer;
use uuid::Uuid;
use zxcvbn::zxcvbn;

// TODO: Some APIs here rely on "WHERE login_token = ?" for verification, but we don't check if the login token is valid
// It may not be valid if a user changes their password on one device, and stays logged in on another
// We need to verify that the query actually changed something
// (This isn't a security issue, but the client will think their request succeeded when it actually failed)

// TODO: Shouldn't chain sql queries...
// Although I think we need to for things like verifying the user

// TODO: Make all of the routes use ErrorResponse. I've done it for the sign up, but the rest needs to be done too

#[derive(Clone)]
struct AppState {
    db_pool: AnyPool,
}

#[tokio::main]
async fn main() {
    let database_url = env::var("DATABASE_URL")
        .unwrap_or("sqlite:database.sqlite3?mode=rwc".into());

    sqlx::any::install_default_drivers();
    let db_pool = AnyPoolOptions::new()
        .max_connections(8)
        .connect(&database_url)
        .await
        .expect("Failed to connect to the database");

    sqlx::migrate!("./migrations")
        .run(&db_pool)
        .await
        .expect("Failed to run database migrations");

    let state = AppState {
        db_pool,
    };

    let app = Router::new()
        .route("/", get(root))
        .route("/status", get(status))
        .route("/register", post(sign_up))
        .route("/login", post(login))
        .route("/levels", get(get_levels))
        .route("/levels", post(publish_level))
        .route("/levels/{id}", get(get_level_data))
        .route("/levels/{id}", delete(delete_level))
        .route("/account", get(account_info))
        .route("/change_username", post(change_username))
        .route("/change_password", post(change_password))
        .route("/delete_account", post(delete_account))
        .route("/comments", get(get_comments))
        .route("/comments", post(post_comment))
        .route("/comments/{id}", delete(delete_comment))
        .route("/expert", post(post_expert))
        .with_state(state)
        .layer(CorsLayer::permissive())
        .layer(HelmetLayer::new(Helmet::default()));
        
    let addr = format!("{}:{}",
        std::env::var("HOST").unwrap_or("localhost".into()),
        std::env::var("PORT").unwrap_or("3000".into()));

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .expect("An error was encountered when listening");

    axum::serve(listener, app).await.unwrap();
}

// TODO: Get rid of these, maybe
async fn get_id_from_login_token(db_pool: &AnyPool, login_token: String) -> Result<String, String> {
    let db_res = sqlx::query::<sqlx::Any>("SELECT id FROM users WHERE login_token = ?;")
        .bind(&login_token)
        .fetch_one(db_pool).await;

    if db_res.is_err() {
        return Err("FAILED get_id_from_login_token".to_string());
    }

    Ok(db_res.unwrap().get("id"))
}

async fn get_username_from_id(db_pool: &AnyPool, id: String) -> Result<String, String> {
    let db_res = sqlx::query::<sqlx::Any>("SELECT username FROM users WHERE id = ?;")
        .bind(&id)
        .fetch_one(db_pool).await;

    if db_res.is_err() {
        return Err("FAILED get_username_from_id".to_string());
    }

    Ok(db_res.unwrap().get("username"))
}

async fn is_supporter(db_pool: &AnyPool, id: String) -> Result<bool, String> {
    let db_res = sqlx::query::<sqlx::Any>("SELECT is_supporter FROM users WHERE id = ?;")
    .bind(&id)
    .fetch_one(db_pool).await;

    if db_res.is_err() {
        println!("{:?}", db_res.err());
        return Err("FAILED is_supporter".to_string());
    }

    // sqlx doesn't like bools with AnyDriver
    let is_supporter: i16 = db_res.unwrap().get("is_supporter");
    Ok(if is_supporter == 1 { true } else { false })
}

async fn is_expert(db_pool: &AnyPool, id: String) -> Result<bool, String> {
    let db_res = sqlx::query::<sqlx::Any>("SELECT is_expert FROM users WHERE id = ?;")
    .bind(&id)
    .fetch_one(db_pool).await;

    if db_res.is_err() {
        println!("{:?}", db_res.err());
        return Err("FAILED is_expert".to_string());
    }

    // sqlx doesn't like bools with AnyDriver
    let is_expert: i16 = db_res.unwrap().get("is_expert");
    Ok(if is_expert == 1 { true } else { false })
}

async fn is_moderator(db_pool: &AnyPool, id: String) -> Result<bool, String> {
    let db_res = sqlx::query::<sqlx::Any>("SELECT is_moderator FROM users WHERE id = ?;")
    .bind(&id)
    .fetch_one(db_pool).await;

    if db_res.is_err() {
        println!("{:?}", db_res.err());
        return Err("FAILED is_moderator".to_string());
    }

    // sqlx doesn't like bools with AnyDriver
    let is_mod: i16 = db_res.unwrap().get("is_moderator");
    Ok(if is_mod == 1 { true } else { false })
}

async fn get_id_from_username(db_pool: &AnyPool, username: String) -> Result<String, String> {
    let db_res = sqlx::query::<sqlx::Any>("SELECT id FROM users WHERE UPPER(username) LIKE UPPER(?);")
        .bind(&username)
        .fetch_one(db_pool).await;

    if db_res.is_err() {
        return Err("FAILED".to_string());
    }

    Ok(db_res.unwrap().get("id"))
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    message: String,
}

async fn root() -> &'static str {
    "This is a server for the video game Play Maker. Find more information at https://codeberg.org/MysticJungle/play-maker-server"
}

#[derive(Serialize)]
struct ServerStatus {
    version: u8,
    brand_id: String,
    brand_title: String,
    brand_msg: String,
    motd: Option<String>,
    source_code: Option<String>,
}

async fn status() -> Json<ServerStatus> {
    Json(ServerStatus {
        version: 1,
        brand_id: "official".to_string(), // If you fork or create a custom implementation, change this
        brand_title: "Official".to_string(),
        brand_msg: "Find this server at https://codeberg.org/MysticJungle/play-maker-server".to_owned(),
        motd: env::var("SERVER_MOTD").ok(),
        source_code: Some("https://codeberg.org/MysticJungle/play-maker-server".to_owned()),
    })
}

fn validate_username(username: String) -> Result<String, String> {
    if username.len() < 2 {
        return Err("Username must be at least 2 characters long".to_owned());
    } else if username.len() > 25 {
        return Err("Username may be at most 25 characters long".to_owned());
    } else if username.contains(" ") || username.contains("\n") || username.contains("\t") || username.trim() != username {
        return Err("Username must not contain spaces".to_owned());
    } else if !username.chars().all(char::is_alphanumeric) {
        return Err("Username must only contain letters and numbers".to_owned());
    } else if !username.is_ascii() {
        return Err("Username must be ASCII".to_owned());
    } /*else if username.is_inappropriate() {
        return Err("Username is inappropriate".to_owned());
    }*/

    Ok("Username is valid".to_owned())
}

fn validate_password(password: String, user_inputs: &[&str]) -> Result<(), String> {
    if password.len() < 8 {
        return Err("Password must be at least 8 characters long".to_owned());
    } else if password.len() > 1024 {
        return Err("Password may be at most 1024 characters long".to_owned());
    } else if password != password.trim() {
        return Err("Password must not start or end with whitespace".to_owned());
    } else if zxcvbn(&password, user_inputs).score() < zxcvbn::Score::Three {
        return Err("Password is insecure".to_owned());
    }

    Ok(())
}

#[derive(Deserialize)]
struct SignUpReq {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct SignUpRes {
    login_token: String,
    id: String,
}

async fn sign_up(
    State(state): State<AppState>,
    Json(payload): Json<SignUpReq>,
) -> Result<(StatusCode, Json<SignUpRes>), (StatusCode, Json<ErrorResponse>)> {
    let username_valid = validate_username(payload.username.clone());
    if username_valid.is_err() {
        return Err((StatusCode::BAD_REQUEST, Json(ErrorResponse {
            message: username_valid.unwrap_err(),
        })));
    }
    
    if let Err(message) = validate_password(payload.password.clone(), &[&payload.username.clone()]) {
        return Err((StatusCode::BAD_REQUEST, Json(ErrorResponse {
            message: message,
        })));
    }

    let username_taken = get_id_from_username(&state.db_pool, payload.username.clone()).await;
    if username_taken.is_ok() {
        return Err((StatusCode::BAD_REQUEST, Json(ErrorResponse {
            message: "Username is taken".to_owned(),
        })));
    }

    // Casted to i64 because the generic database pool doesn't like u64
    let time: i64 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let id = Uuid::new_v4().to_string();
    let login_token = Uuid::new_v4().to_string();

    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let password_hash = argon2.hash_password(payload.password.as_bytes(), &salt).expect("Failed to hash password").to_string();

    let db_res = sqlx::query::<sqlx::Any>("INSERT INTO users (id, username, password_hash, login_token, created_at) VALUES (?, ?, ?, ?, ?);")
        .bind(&id)
        .bind(&payload.username)
        .bind(password_hash)
        .bind(&login_token)
        .bind(time)
        .execute(&state.db_pool).await;

    if db_res.is_err() {
        eprintln!("ERROR: Creating user: {}", db_res.unwrap_err());
        return Err((StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse {
            message: "Database error".to_owned(),
        })));
    }

    return Ok((StatusCode::CREATED, Json(SignUpRes {
        login_token: login_token,
        id: id
    })));
}

#[derive(Deserialize)]
struct LoginReq {
    username: String,
    password: String,
}

#[derive(Serialize)]
struct LoginRes {
    login_token: Option<String>,
    id: Option<String>,
    message: Option<String>,
}

async fn login(
    State(state): State<AppState>,
    Json(payload): Json<LoginReq>,
) -> (StatusCode, Json<LoginRes>) {
    let db_res = sqlx::query::<sqlx::Any>("SELECT password_hash, login_token, id FROM users WHERE username = ?;")
        .bind(payload.username)
        .fetch_one(&state.db_pool).await;

    if db_res.is_err() {
        return (StatusCode::BAD_REQUEST, Json(LoginRes {
            message: Some("Incorrect username or password".to_string()),
            login_token: None,
            id: None,
        }));
    }

    let parsed_hash = PasswordHash::new(db_res.as_ref().unwrap().get("password_hash")).unwrap();
    let login_res = Argon2::default().verify_password(payload.password.as_bytes(), &parsed_hash);

    if login_res.is_err() {
        return (StatusCode::BAD_REQUEST, Json(LoginRes {
            message: Some("Incorrect username or password".to_string()),
            login_token: None,
            id: None,
        }));
    }

    return (StatusCode::OK, Json(LoginRes {
        login_token: Some(db_res.as_ref().unwrap().get("login_token")),
        id: Some(db_res.unwrap().get("login_token")),
        message: None,
    }));
}

#[derive(Deserialize)]
struct GetLevelsReq {
    limit: u8,
    offset: u32,
    id: Option<String>,
    author_id: Option<String>,
    login_token: Option<String>,
    self_only: Option<bool>,
}

#[derive(Serialize)]
struct LevelInfo {
    id: String,
    author_id: String,
    author_username: String,
    title: String,
    upload_time: u64, // use created_at, still exists for older clients
    created_at: u64,
    supporter: bool,
    supporter_emphasis: bool,
    author_suffix: Option<String>,
    bg_style: Option<String>,
    rainbow_title: bool,
    rainbow_author: bool,
    rainbow_upload_date: bool,
    rainbow_best_time: bool,
    
}

#[derive(Serialize)]
struct GetLevelsRes {
    message: Option<String>,
    levels: Option<Vec<LevelInfo>>,
    last_page: Option<bool>,
}

async fn get_levels(
    State(state): State<AppState>,
    Query(params): Query<GetLevelsReq>,
) -> (StatusCode, Json<GetLevelsRes>) {
    if params.limit > 100 {
        return (StatusCode::BAD_REQUEST, Json(GetLevelsRes {
            message: Some("Maximum limit is 100".to_string()),
            levels: None,
            last_page: None,
        }));
    }

    let mut author_id: Option<String> = params.author_id;
    if params.login_token.is_some() && params.self_only.unwrap_or(false) {
        let author_id_res = get_id_from_login_token(&state.db_pool, params.login_token.unwrap()).await;
        
        if author_id_res.is_err() {
            return (StatusCode::BAD_REQUEST, Json(GetLevelsRes {
                message: Some("Invalid login token".to_string()),
                levels: None,
                last_page: None,
            }));
        }

        author_id = Some(author_id_res.unwrap());
    }
    
    let db_res: Result<Vec<AnyRow>, Error>;

    // We add 1 to the limit, because we check if it's the last page by seeing if there is less than we requested
    if params.id.is_some() {
        db_res = sqlx::query::<sqlx::Any>("SELECT * FROM levels WHERE id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?;")
            .bind(params.id)
            .bind((params.limit + 1) as i16)
            .bind(params.offset as i32)
            .fetch_all(&state.db_pool).await;
    } else if author_id.is_some() {
        db_res = sqlx::query::<sqlx::Any>("SELECT * FROM levels WHERE user_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?;")
            .bind(author_id)
            .bind((params.limit + 1) as i16)
            .bind(params.offset as i32)
            .fetch_all(&state.db_pool).await;
    } else {
        db_res = sqlx::query::<sqlx::Any>("SELECT * FROM levels ORDER BY created_at DESC LIMIT ? OFFSET ?;")
            .bind((params.limit + 1) as i16)
            .bind(params.offset as i32)
            .fetch_all(&state.db_pool).await;
    }

    if db_res.is_err() {
        eprintln!("ERROR: Getting levels failed");
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(GetLevelsRes {
            message: Some("Database error".to_string()),
            levels: None,
            last_page: None,
        }));
    }

    let mut levels: Vec<LevelInfo> = Vec::new();
    for level in db_res.unwrap() {
        let supporter = is_supporter(&state.db_pool, level.get("user_id"))
            .await
            .unwrap();

        let expert = is_expert(&state.db_pool, level.get("user_id"))
            .await
            .unwrap();
        
        levels.push(LevelInfo {
            id: level.get("id"),
            author_id: level.get("user_id"),
            author_username: get_username_from_id(&state.db_pool, level.get("user_id")).await.unwrap(),
            title: level.get("title"),
            upload_time: level.get::<i64, _>("created_at") as u64,
            created_at: level.get::<i64, _>("created_at") as u64,
            supporter: supporter,
            supporter_emphasis: supporter,
            author_suffix: if supporter { Some("(Supporter)".to_owned()) } else if expert { Some("(Expert)".to_owned()) } else { None },
            bg_style: if supporter { Some("yellow".to_owned()) } else if expert { Some("orange".to_owned()) } else { None },
            rainbow_title: supporter,
            rainbow_author: supporter,
            rainbow_upload_date: supporter,
            rainbow_best_time: supporter,
        });
    }
    
    let last_page = levels.len() <= params.limit.into();
    if !last_page {
        levels.pop();
    }

    (StatusCode::OK, Json(GetLevelsRes {
        message: None,
        levels: Some(levels),
        last_page: Some(last_page),
    }))
}

#[derive(Deserialize)]
struct PublishLevelReq {
    client_level_id: String,
    title: String,
    data: String,
}

#[derive(Serialize)]
struct PublishLevelRes {
    id: Option<String>,
    message: Option<String>,
}

async fn publish_level(
    State(state): State<AppState>,
    TypedHeader(auth): TypedHeader<Authorization<Bearer>>,
    Json(payload): Json<PublishLevelReq>,
) -> (StatusCode, Json<PublishLevelRes>) {
    if payload.title.trim().len() < 1 {
        return (StatusCode::BAD_REQUEST, Json(PublishLevelRes {
            message: Some("Level title is too short".to_string()),
            id: None,
        }));
    } else if payload.title.len() > 50 {
        return (StatusCode::BAD_REQUEST, Json(PublishLevelRes {
            message: Some("Level title is too long".to_string()),
            id: None,
        }));
    } else if payload.title.trim() == "Untitled" {
        return (StatusCode::BAD_REQUEST, Json(PublishLevelRes {
            message: Some("You must give your level a name".to_string()),
            id: None,
        }));
    } else if !payload.title.is_ascii() {
        return (StatusCode::BAD_REQUEST, Json(PublishLevelRes {
            message: Some("Level title must be ASCII".to_string()),
            id: None,
        }));
    } else if payload.client_level_id.len() < 5 || payload.client_level_id.len() > 100 {
        return (StatusCode::BAD_REQUEST, Json(PublishLevelRes {
            message: Some("Invalid client level ID".to_string()),
            id: None,
        }));
    } else if payload.data.len() > 524288 {
        return (StatusCode::BAD_REQUEST, Json(PublishLevelRes {
            message: Some("Level file size is too big".to_string()),
            id: None,
        }));
    } /*else if payload.title.is_inappropriate() {
        return (StatusCode::BAD_REQUEST, Json(PublishLevelRes {
            message: Some("Level title is inappropriate".to_string()),
            id: None,
        }));
    }*/

    let id = Uuid::new_v4().to_string();
    // Casted to i64 because the generic database pool doesn't like u64
    let time: i64 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let author_id = get_id_from_login_token(&state.db_pool, auth.token().to_owned()).await;

    if author_id.is_err() {
        return (StatusCode::BAD_REQUEST, Json(PublishLevelRes {
            message: Some("Invalid login token".to_string()),
            id: None,
        }));
    }

    let db_res = sqlx::query::<sqlx::Any>("INSERT INTO levels (id, client_level_id, user_id, title, created_at, level_data_native) VALUES (?, ?, ?, ?, ?, ?);")
        .bind(&id)
        .bind(payload.client_level_id)
        .bind(author_id.unwrap())
        .bind(payload.title.trim())
        .bind(time)
        .bind(payload.data)
        .execute(&state.db_pool).await;

    if db_res.is_err() {
        if db_res.as_ref().unwrap_err().to_string().contains("UNIQUE constraint failed") {
            return (StatusCode::BAD_REQUEST, Json(PublishLevelRes {
                message: Some("This level is already uploaded.\nDelete the old version to reupload.".to_string()),
                id: None,
            }));
        }

        eprintln!("ERROR: Publishing level failed: {}", db_res.unwrap_err());
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(PublishLevelRes {
            message: Some("Database error".to_string()),
            id: None,
        }));
    }
    
    (StatusCode::CREATED, Json(PublishLevelRes {
        id: Some(id),
        message: None
    }))
}

#[derive(Serialize)]
struct GetLevelDataRes {
    level_data_native: Option<String>,
    message: Option<String>,
}

async fn get_level_data(
    State(state): State<AppState>,
    Path(id): Path<String>,
) -> (StatusCode, Json<GetLevelDataRes>) {
    let db_res = sqlx::query::<sqlx::Any>("SELECT * FROM levels WHERE id = ?;")
        .bind(id)
        .fetch_one(&state.db_pool).await;

    if db_res.is_err() {
        eprintln!("ERROR: Getting specific level failed");
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(GetLevelDataRes {
            message: Some("Database error".to_string()),
            level_data_native: None,
        }));
    }

    return (StatusCode::OK, Json(GetLevelDataRes {
        level_data_native: db_res.unwrap().get("level_data_native"),
        message: None,
    }));
}

#[derive(Serialize)]
struct DeleteLevelRes {
    message: Option<String>,
}

async fn delete_level(
    State(state): State<AppState>,
    Path(id): Path<String>,
    TypedHeader(auth): TypedHeader<Authorization<Bearer>>,
) -> (StatusCode, Json<DeleteLevelRes>) {
    let user_id = get_id_from_login_token(&state.db_pool, auth.token().to_owned()).await;
    if user_id.is_err() {
        return (StatusCode::BAD_REQUEST, Json(DeleteLevelRes {
            message: Some("Invalid login token".to_string()),
        }));
    }

    let db_res: Result<AnyQueryResult, Error>;
    let is_mod = is_moderator(&state.db_pool, user_id.as_ref().unwrap().to_string()).await;
    if is_mod.is_ok() && is_mod.unwrap() {
        db_res = sqlx::query::<sqlx::Any>("DELETE FROM levels WHERE id = ?;")
        .bind(id)
        .execute(&state.db_pool).await;
    } else {
        db_res = sqlx::query::<sqlx::Any>("DELETE FROM levels WHERE id = ? AND user_id = ?;")
        .bind(id)
        .bind(user_id.unwrap())
        .execute(&state.db_pool).await;
    }

    if db_res.is_err() {
        eprintln!("ERROR: Deleting level failed: {}", db_res.unwrap_err());
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(DeleteLevelRes {
            message: Some("Database error".to_string()),
        }));
    }
    
    (StatusCode::OK, Json(DeleteLevelRes {
        message: None,
    }))
}

#[derive(Serialize)]
struct AccountInfoRes {
    id: Option<String>,
    username: Option<String>,
    message: Option<String>,
    motd: Option<String>,
    expert: Option<bool>,
    server_website: Option<String>,
    server_donation: Option<String>,
    server_source_code: Option<String>,
    server_mastodon: Option<String>,
    server_lemmy: Option<String>,
    server_peertube: Option<String>,
    server_simplex_chat: Option<String>,
    server_matrix: Option<String>,
    server_xmpp: Option<String>,
    server_session_messenger: Option<String>,
}


async fn account_info(
    State(state): State<AppState>,
    TypedHeader(auth): TypedHeader<Authorization<Bearer>>,
) -> (StatusCode, Json<AccountInfoRes>) {
    let id = get_id_from_login_token(&state.db_pool, auth.token().to_owned()).await;
    if id.is_err() {
        return (StatusCode::BAD_REQUEST, Json(AccountInfoRes {
            message: Some("Invalid login token".to_string()),
            id: None,
            username: None,
            motd: None,
            expert: None,
            server_website: None,
            server_donation: None,
            server_source_code: None,
            server_mastodon: None,
            server_lemmy: None,
            server_peertube: None,
            server_simplex_chat: None,
            server_matrix: None,
            server_xmpp: None,
            server_session_messenger: None,
        }));
    }

    let username = get_username_from_id(&state.db_pool, id.clone().unwrap()).await;
    if username.is_err() {
        eprintln!("Unexpected error getting account info for id: {}", id.unwrap());
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(AccountInfoRes {
            message: Some("Database error".to_string()),
            id: None,
            username: None,
            motd: None,
            expert: None,
            server_website: None,
            server_donation: None,
            server_source_code: None,
            server_mastodon: None,
            server_lemmy: None,
            server_peertube: None,
            server_simplex_chat: None,
            server_matrix: None,
            server_xmpp: None,
            server_session_messenger: None,
        }));
    }

    let expert = is_expert(&state.db_pool, id.as_ref().unwrap().to_string())
            .await
            .unwrap();
    
    (StatusCode::OK, Json(AccountInfoRes {
        id: Some(id.unwrap()),
        username: Some(username.unwrap()),
        message: None,
        motd: env::var("SERVER_MOTD").ok(),
        expert: Some(expert),
        server_website: env::var("SERVER_WEBSITE").ok(),
        server_donation: env::var("SERVER_DONATION").ok(),
        server_source_code: None,
        server_mastodon: env::var("SERVER_MASTODON").ok(),
        server_lemmy: env::var("SERVER_LEMMY").ok(),
        server_peertube: env::var("SERVER_PEERTUBE").ok(),
        server_simplex_chat: env::var("SERVER_SIMPLEX_CHAT").ok(),
        server_matrix: env::var("SERVER_MATRIX").ok(),
        server_xmpp: env::var("SERVER_XMPP").ok(),
        server_session_messenger: env::var("SERVER_SESSION_MESSENGER").ok(),
    }))
}

#[derive(Deserialize)]
struct ChangeUsernameReq {
    username: String,
}

#[derive(Serialize)]
struct ChangeUsernameRes {
    message: Option<String>,
}

async fn change_username(
    State(state): State<AppState>,
    TypedHeader(auth): TypedHeader<Authorization<Bearer>>,
    Json(payload): Json<ChangeUsernameReq>,
) -> (StatusCode, Json<ChangeUsernameRes>) {
    let username_valid = validate_username(payload.username.clone());
    if username_valid.is_err() {
        return (StatusCode::BAD_REQUEST, Json(ChangeUsernameRes {
            message: Some(username_valid.unwrap_err()),
        }));
    }

    let username_taken = get_id_from_username(&state.db_pool, payload.username.clone()).await;
    if username_taken.is_ok() {
        // We let them change their username to their current once, they they can change capitalization
        let id = get_id_from_login_token(&state.db_pool, auth.token().to_owned()).await;
        if id.is_err() {
            return (StatusCode::BAD_REQUEST, Json(ChangeUsernameRes {
                message: Some("Invalid login token".to_string()),
            }));
        }

        if id.unwrap() != username_taken.unwrap() {
            return (StatusCode::BAD_REQUEST, Json(ChangeUsernameRes {
                message: Some("Username is taken".to_string()),
            }));
        }
    }

    let db_res = sqlx::query::<sqlx::Any>("UPDATE users SET username = ? WHERE login_token = ?;")
        .bind(payload.username)
        .bind(auth.token())
        .execute(&state.db_pool).await;

    if db_res.is_err() {
        eprintln!("ERROR: Changing username failed: {}", db_res.unwrap_err());
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(ChangeUsernameRes {
            message: Some("Database error".to_string()),
        }));
    }

    (StatusCode::OK, Json(ChangeUsernameRes {
        message: None,
    }))
}

#[derive(Deserialize)]
struct ChangePasswordReq {
    // Changing your password requires the old one and not just the login token
    // because if someone gets their account compromised via sharing their options file
    // then the account stealer will not be able to lock them out of their account
    // and the real account owner will be able to lock the account stealer out
    old_password: String,
    password: String,
}

#[derive(Serialize)]
struct ChangePasswordRes {
    login_token: Option<String>,
    message: Option<String>,
}

async fn change_password(
    State(state): State<AppState>,
    TypedHeader(auth): TypedHeader<Authorization<Bearer>>,
    Json(payload): Json<ChangePasswordReq>,
) -> (StatusCode, Json<ChangePasswordRes>) {
    // TODO: Put their username in the user inputs, like with sign up
    if let Err(message) = validate_password(payload.password.clone(), &[]) {
        return (StatusCode::BAD_REQUEST, Json(ChangePasswordRes {
            message: Some(message),
            login_token: None,
        }));
    }

    let db_res_check = sqlx::query::<sqlx::Any>("SELECT password_hash FROM users WHERE login_token = ?;")
        .bind(auth.token())
        .fetch_one(&state.db_pool).await;

    if db_res_check.is_err() {
        return (StatusCode::BAD_REQUEST, Json(ChangePasswordRes {
            message: Some("Old password is incorrect".to_string()),
            login_token: None,
        }));
    }

    let parsed_hash = PasswordHash::new(db_res_check.as_ref().unwrap().get("password_hash")).unwrap();
    let login_res = Argon2::default().verify_password(payload.old_password.as_bytes(), &parsed_hash);

    if login_res.is_err() {
        return (StatusCode::BAD_REQUEST, Json(ChangePasswordRes {
            message: Some("Old password is incorrect".to_string()),
            login_token: None,
        }));
    }

    let login_token = Uuid::new_v4().to_string();

    let salt = SaltString::generate(&mut OsRng);
    let argon2 = Argon2::default();
    let password_hash = argon2.hash_password(payload.password.as_bytes(), &salt).expect("Failed to hash password").to_string();

    let db_res = sqlx::query::<sqlx::Any>("UPDATE users SET password_hash = ?, login_token = ? WHERE login_token = ?;")
        .bind(password_hash)
        .bind(&login_token)
        .bind(auth.token())
        .execute(&state.db_pool).await;

    if db_res.is_err() {
        eprintln!("ERROR: Changing password failed: {}", db_res.unwrap_err());
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(ChangePasswordRes {
            message: Some("Database error".to_string()),
            login_token: None,
        }));
    }

    return (StatusCode::OK, Json(ChangePasswordRes {
        login_token: Some(login_token),
        message: None,
    }));
}


#[derive(Deserialize)]
struct DeleteAccountReq {
    // Requires their password for the same reason that changing passwords does
    password: String,
}

#[derive(Serialize)]
struct DeleteAccountRes {
    message: Option<String>,
}

async fn delete_account(
    State(state): State<AppState>,
    TypedHeader(auth): TypedHeader<Authorization<Bearer>>,
    Json(payload): Json<DeleteAccountReq>,
) -> (StatusCode, Json<DeleteAccountRes>) {
    let db_res_check = sqlx::query::<sqlx::Any>("SELECT password_hash FROM users WHERE login_token = ?;")
        .bind(auth.token())
        .fetch_one(&state.db_pool).await;

    if db_res_check.is_err() {
        return (StatusCode::BAD_REQUEST, Json(DeleteAccountRes {
            message: Some("Password is incorrect".to_string()),
        }));
    }

    let parsed_hash = PasswordHash::new(db_res_check.as_ref().unwrap().get("password_hash")).unwrap();
    let login_res = Argon2::default().verify_password(payload.password.as_bytes(), &parsed_hash);

    if login_res.is_err() {
        return (StatusCode::BAD_REQUEST, Json(DeleteAccountRes {
            message: Some("Password is incorrect".to_string()),
        }));
    }

    let db_res = sqlx::query::<sqlx::Any>("DELETE FROM users WHERE login_token = ?;")
        .bind(auth.token())
        .execute(&state.db_pool).await;

    if db_res.is_err() {
        eprintln!("ERROR: Deleting account failed: {}", db_res.unwrap_err());
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(DeleteAccountRes {
            message: Some("Database error".to_string()),
        }));
    }

    return (StatusCode::OK, Json(DeleteAccountRes {
        message: None,
    }));
}

#[derive(Deserialize)]
struct GetCommentsReq {
    limit: u8,
    offset: u32,
    level_id: String,
}

#[derive(Serialize)]
struct Comment {
    id: String,
    author_id: String,
    author_username: String,
    message: String,
    created_at: u64,
    author_suffix: Option<String>,
    best_time: Option<f64>,
    beat_secret_ending: bool,
    can_delete_comment: bool,
}

#[derive(Serialize)]
struct GetCommentsRes {
    message: Option<String>,
    comments: Option<Vec<Comment>>,
    last_page: Option<bool>,
    can_delete_level: Option<bool>,
}

async fn get_comments(
    State(state): State<AppState>,
    option_auth: Option<TypedHeader<Authorization<Bearer>>>,
    Query(params): Query<GetCommentsReq>,
) -> (StatusCode, Json<GetCommentsRes>) {
    if params.limit > 100 {
        return (StatusCode::BAD_REQUEST, Json(GetCommentsRes {
            message: Some("Maximum limit is 100".to_string()),
            comments: None,
            last_page: None,
            can_delete_level: None,
        }));
    }

    // We add 1 to the limit, because we check if it's the last page by seeing if there is less than we requested
    // The cast of best_time as REAL is required because with sqlite if it is an exact int like 2.00 then it will give us a BIGINT which causes an error with the conversion to f64
    let db_res: Result<Vec<AnyRow>, Error> = sqlx::query::<sqlx::Any>("SELECT id, user_id, level_id, comment, created_at, CAST(best_time AS REAL) as best_time, beat_secret_ending FROM comments WHERE level_id = ? ORDER BY created_at DESC LIMIT ? OFFSET ?;")
            .bind(params.level_id.clone())
            .bind((params.limit + 1) as i16)
            .bind(params.offset as i32)
            .fetch_all(&state.db_pool).await;

    if db_res.is_err() {
        eprintln!("ERROR: Getting comments failed");
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(GetCommentsRes {
            message: Some("Database error".to_string()),
            comments: None,
            last_page: None,
            can_delete_level: None,
        }));
    }

    let mut is_mod = false;
    let mut is_author = false;
    if option_auth.is_some() {
        let user_id = get_id_from_login_token(&state.db_pool, option_auth.as_ref().unwrap().token().to_owned()).await;
        if user_id.is_ok() {
            let moderator = is_moderator(&state.db_pool, user_id.as_ref().unwrap().to_string()).await;
            is_mod = moderator.is_ok() && moderator.unwrap();
            let db_res_author = sqlx::query::<sqlx::Any>("SELECT user_id FROM levels WHERE id = ?;")
                .bind(params.level_id)
                .fetch_one(&state.db_pool).await;
            is_author = db_res_author.is_ok() && user_id.unwrap() == db_res_author.unwrap().get::<String, _>("user_id");
        }
        
    }

    let mut comments: Vec<Comment> = Vec::new();
    for comment in db_res.unwrap() {
        let supporter = is_supporter(&state.db_pool, comment.get("user_id"))
            .await
            .unwrap();

        let expert = is_expert(&state.db_pool, comment.get("user_id"))
            .await
            .unwrap();

        let mut is_comment_author = false;
        if option_auth.is_some() {
            let user_id = get_id_from_login_token(&state.db_pool, option_auth.as_ref().unwrap().token().to_owned()).await;
            if user_id.is_ok() {
                is_comment_author = user_id.unwrap() == comment.get::<String, _>("user_id");
            }
        }
        
        comments.push(Comment {
            id: comment.get("id"),
            author_id: comment.get("user_id"),
            author_username: get_username_from_id(&state.db_pool, comment.get("user_id")).await.unwrap(),
            message: comment.get("comment"),
            created_at: comment.get::<i64, _>("created_at") as u64,
            author_suffix: if supporter { Some("(Supporter)".to_owned()) } else if expert { Some("(Expert)".to_owned()) } else { None },
            best_time: comment.get("best_time"),
            beat_secret_ending: if comment.get::<i16, _>("beat_secret_ending") == 1 { true } else { false },
            can_delete_comment: is_mod || is_comment_author,
        });
    }
    
    let last_page = comments.len() <= params.limit.into();
    if !last_page {
        comments.pop();
    }
    
    let can_delete_level = is_mod || is_author;

    (StatusCode::OK, Json(GetCommentsRes {
        message: None,
        comments: Some(comments),
        last_page: Some(last_page),
        can_delete_level: Some(can_delete_level),
    }))
}

#[derive(Deserialize)]
struct PostCommentReq {
    level_id: String,
    message: String,
    best_time: Option<f64>,
    least_jumps: Option<u32>,
    most_coins: Option<u32>,
    beat_secret_ending: Option<bool>, // Option because older versions don't send this
}

#[derive(Serialize)]
struct PostCommentRes {
    id: Option<String>,
    message: Option<String>,
}

async fn post_comment(
    State(state): State<AppState>,
    TypedHeader(auth): TypedHeader<Authorization<Bearer>>,
    Json(payload): Json<PostCommentReq>,
) -> (StatusCode, Json<PostCommentRes>) {
    if payload.message.trim().len() < 1 {
        return (StatusCode::BAD_REQUEST, Json(PostCommentRes {
            message: Some("Comment is too short".to_string()),
            id: None,
        }));
    } else if payload.message.len() > 1000 {
        return (StatusCode::BAD_REQUEST, Json(PostCommentRes {
            message: Some("Comment is too long".to_string()),
            id: None,
        }));
    } else if !payload.message.is_ascii() {
        return (StatusCode::BAD_REQUEST, Json(PostCommentRes {
            message: Some("Comment must be ASCII".to_string()),
            id: None,
        }));
    }
    
    let mut best_time = payload.best_time;
    if payload.best_time.is_some() && payload.best_time.unwrap() < 0.0 {
        best_time = None
    } else if payload.best_time.is_some() && payload.best_time.unwrap() > 86_400.0 {
        best_time = None
    }

    let mut least_jumps: Option<i32> = None;
    if payload.least_jumps.is_some() {
        least_jumps = Some(payload.least_jumps.unwrap() as i32)
    }

    let mut most_coins: Option<i32> = None;
    if payload.most_coins.is_some() {
        most_coins = Some(payload.most_coins.unwrap() as i32)
    }

    let beat_secret_ending: bool = payload.beat_secret_ending.is_some() && payload.beat_secret_ending.unwrap();

    // TODO: Make sure the level id exists, if the foreign key reference doesn't do it for us

    let id = Uuid::new_v4().to_string();
    // Casted to i64 because the generic database pool doesn't like u64
    let time: i64 = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs() as i64;
    let author_id = get_id_from_login_token(&state.db_pool, auth.token().to_owned()).await;

    if author_id.is_err() {
        return (StatusCode::BAD_REQUEST, Json(PostCommentRes {
            message: Some("Invalid login token".to_string()),
            id: None,
        }));
    }

    let db_res = sqlx::query::<sqlx::Any>("INSERT INTO comments (id, user_id, level_id, comment, best_time, least_jumps, most_coins, beat_secret_ending, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?);")
        .bind(&id)
        .bind(author_id.unwrap())
        .bind(payload.level_id.trim())
        .bind(payload.message.trim())
        .bind(best_time)
        .bind(least_jumps)
        .bind(most_coins)
        .bind(beat_secret_ending)
        .bind(time)
        .execute(&state.db_pool).await;

    if db_res.is_err() {
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(PostCommentRes {
            message: Some("Database error".to_string()),
            id: None,
        }));
    }
    
    (StatusCode::CREATED, Json(PostCommentRes {
        id: Some(id),
        message: None
    }))
}

#[derive(Serialize)]
struct DeleteCommentRes {
    message: Option<String>,
}

async fn delete_comment(
    State(state): State<AppState>,
    Path(id): Path<String>,
    TypedHeader(auth): TypedHeader<Authorization<Bearer>>,
) -> (StatusCode, Json<DeleteCommentRes>) {
    let user_id = get_id_from_login_token(&state.db_pool, auth.token().to_owned()).await;
    if user_id.is_err() {
        return (StatusCode::BAD_REQUEST, Json(DeleteCommentRes {
            message: Some("Invalid login token".to_string()),
        }));
    }

    let db_res: Result<AnyQueryResult, Error>;
    let is_mod = is_moderator(&state.db_pool, user_id.as_ref().unwrap().to_string()).await;
    if is_mod.is_ok() && is_mod.unwrap() {
        db_res = sqlx::query::<sqlx::Any>("DELETE FROM comments WHERE id = ?;")
        .bind(id)
        .execute(&state.db_pool).await;
    } else {
        db_res = sqlx::query::<sqlx::Any>("DELETE FROM comments WHERE id = ? AND user_id = ?;")
        .bind(id)
        .bind(user_id.unwrap())
        .execute(&state.db_pool).await;
    }

    if db_res.is_err() {
        eprintln!("ERROR: Deleting comment failed: {}", db_res.unwrap_err());
        return (StatusCode::INTERNAL_SERVER_ERROR, Json(DeleteCommentRes {
            message: Some("Database error".to_string()),
        }));
    }
    
    (StatusCode::OK, Json(DeleteCommentRes {
        message: None,
    }))
}

#[derive(Deserialize)]
struct PostExpertReq {
    expert: bool,
}

#[derive(Serialize)]
struct PostExpertRes {

}

async fn post_expert(
    State(state): State<AppState>,
    TypedHeader(auth): TypedHeader<Authorization<Bearer>>,
    Json(payload): Json<PostExpertReq>,
) -> Result<(StatusCode, Json<PostExpertRes>), (StatusCode, Json<ErrorResponse>)> {
    let db_res = sqlx::query::<sqlx::Any>("UPDATE users SET is_expert = ? WHERE login_token = ?;")
        .bind(if payload.expert { 1 } else { 0 })
        .bind(auth.token())
        .execute(&state.db_pool).await;

    if db_res.is_err() {
        eprintln!("ERROR: Changing expert status failed: {}", db_res.unwrap_err());
        return Err((StatusCode::INTERNAL_SERVER_ERROR, Json(ErrorResponse {
            message: "Database error".to_string(),
        })));
    }

    Ok((StatusCode::OK, Json(PostExpertRes {})))
}
