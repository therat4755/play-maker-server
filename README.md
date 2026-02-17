# Play Maker Server

This is the server for [Play Maker](https://codeberg.org/MysticJungle/play-maker)'s online levels. It can use either PostgreSQL or SQLite as a database. Note: PostgreSQL is untested.

## Environment Variables

- **`HOST` (Defaults to `localhost`)**: A value like `[::]` (All IPv4 and IPv6 addresses) which specifies the address to listen on

- **`PORT` (Defaults to `3000`)**: A value like `80` which specifies the port to listen on

- **`DATABASE_URL` (Defaults to SQLite)**: A value like one of the below
    - PostgreSQL: `postgres://user:pass@host/database`
    - SQLite: `sqlite:database.sqlite3?mode=rwc`

## Running

Run `cargo build --release` to build the server, and then run `target/release/play-maker-server` with the desired environment variables to start the server.
