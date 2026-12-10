# BloomSpace — ЛР №4, вариант 3
Верхогляд Александра и Третьякова Полина, N3350. ИТМО, ПАСЗИ.

## Запуск на macOS
Установите и откройте Docker Desktop. В терминале перейдите в распакованную папку BloomSpace.
```sh
cp .env.example .env
python3 -c 'import secrets; print(secrets.token_hex(32))'
```
Замените SECRET_KEY в .env полученной строкой. Затем:
```sh
docker compose up --build -d
docker compose ps
open http://localhost:5173/register
```
Демо-аккаунты user, moderator, admin имеют пароль BloomDemo!42 (или DEMO_PASSWORD из .env при первом запуске). Это только локальная учебная среда. Новые аккаунты получают user. API: http://localhost:8000/docs.

## Матрица прав
| Роль | read | create | edit | delete | manage |
|---|---|---|---|---|---|
| user | + | − | − | − | − |
| moderator | + | + | + | − | − |
| admin | + | + | + | + | + |

## Структура
backend/app.py — модели, API, аутентификация и RBAC; migrations — Alembic; test_app.py — pytest; frontend/src — React/TypeScript и CSS; docker-compose.yml — три сервиса.

## API и curl
```sh
curl -i http://localhost:8000/api/register -H 'Content-Type: application/json' -d '{"login":"student01","password":"Strong!123"}'
TOKEN=$(curl -s http://localhost:8000/api/login -H 'Content-Type: application/json' -d '{"login":"user","password":"BloomDemo!42"}' | python3 -c 'import sys,json; print(json.load(sys.stdin)["token"])')
curl -i http://localhost:8000/api/events -H "Authorization: Bearer $TOKEN"
curl -i http://localhost:8000/api/events -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' -d '{"title":"Test","description":"Test"}'
```
Ожидаются 201, 200, 403. Повтор регистрации — 409; слабый пароль — 422. POST /api/login выдаёт JWT; GET /api/me возвращает роли и права; GET/POST /api/events — просмотр/создание; PUT/DELETE /api/events/{id} — изменение/удаление; GET /api/users и PUT /api/users/{id}/role (JSON role) — администрирование; GET /api/check/{permission} — демонстрация проверки прав.

## Безопасность: что сделано
Argon2id со случайной солью и параметрами из .env; уникальный логин; JSON-логи событий без тела запроса; ошибки валидации не содержат исходного пароля. JWT HS256 действует час; роль извлекается из БД на каждый запрос. Связи user_roles и role_permissions задают права. UI скрывает недоступные операции, но сервер независимо проверяет их. Ограничения: учебная локальная конфигурация, без TLS, rate limiting и отзыва JWT; демо-аккаунты не предназначены для публичного размещения.

## Проверка и скриншоты
1. `docker compose ps` — три сервиса.
2. Зарегистрируйте student01, повторите регистрацию, попробуйте слабый пароль.
3. Войдите последовательно как user, moderator, admin. Нажмите «Проверить все права» и снимите результаты 200/403. Создайте мероприятие модератором, удалите администратором, назначьте student01 роль moderator и войдите под ним.
4. Проверьте БД:
```sh
docker compose exec db psql -U bloom -d bloom -c '\dt'
docker compose exec db psql -U bloom -d bloom -c 'SELECT login, left(password_hash, 30) AS hash_prefix FROM users;'
docker compose exec db psql -U bloom -d bloom -c 'SELECT * FROM role_permissions;'
docker compose exec backend pytest -q
```
Тесты используют изолированную SQLite, а не рабочую PostgreSQL. В среде подготовки 9 тестов прошли; Docker и браузер не проверены. Для отчёта нужны собственные снимки запуска.
5. Создайте Git-репозиторий, распределите реальные задачи и сделайте коммиты от каждого участника. Снимите `git log --oneline --all --graph`.
