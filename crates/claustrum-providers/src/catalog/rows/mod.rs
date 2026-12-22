//! API-key provider catalog rows in login-listing order.

mod media;
mod models;
mod november;
mod routers;
mod services;

use super::ApiKeyProvider;

const AREAS: &[&[ApiKeyProvider]] = &[
    models::MODELS,
    services::SERVICES,
    november::NOVEMBER,
    routers::ROUTERS,
    models::DECEMBER_MODELS,
    services::DECEMBER_SERVICES,
    media::MEDIA_SERVICES,
    services::CONNECTORS,
];

const fn row_count() -> usize {
    let mut count = 0;
    let mut area = 0;
    while area < AREAS.len() {
        count += AREAS[area].len();
        area += 1;
    }
    count
}

const fn combine_rows() -> [ApiKeyProvider; row_count()] {
    let mut rows = [AREAS[0][0]; row_count()];
    let mut area = 0;
    let mut next = 0;
    while area < AREAS.len() {
        let mut row = 0;
        while row < AREAS[area].len() {
            rows[next] = AREAS[area][row];
            row += 1;
            next += 1;
        }
        area += 1;
    }
    rows
}

pub const API_KEY_PROVIDERS: &[ApiKeyProvider] = &combine_rows();
