# Практична робота 7 (частина 1) — Рефакторинг legacy-модуля авторизації


## Що зроблено

1. **AI Code Review** — виявлено 10 проблем безпеки та якості (`CODE_REVIEW.md`): MD5, ASI-баг у `hashPass`, SQL-ін'єкції, hardcoded JWT secret, довгий термін токена, відсутність rate limiting, некоректний `res.send(401)`, відсутність обробки помилок БД та валідації вхідних даних.

2. **Characterization tests** — 10 тестів на `auth.legacy.js`, що фіксують поточну (legacy) поведінку перед рефакторингом, включно з багом `hashPass → undefined`.

3. **Рефакторинг** — у `auth.js` виправлено ключові проблеми:
   - bcrypt замість MD5;
   - параметризовані SQL-запити (`$1`, `$2`, `$3`);
   - `JWT_SECRET` і `JWT_EXPIRES_IN` з `process.env`;
   - валідація email/пароля/імені;
   - `res.status(401).json(...)`;
   - `try/catch` навколо запитів до БД.

4. **Тести рефактореного модуля** — `auth.refactored.test.js` перевіряє нову поведінку.

## Структура проєкту

```
practice7_1/
├── auth.js                      # Рефакторений модуль авторизації
├── auth.legacy.js               # Legacy-код (для characterization tests)
├── auth.characterization.test.js # Тести поточної legacy-поведінки
├── auth.refactored.test.js      # Тести після рефакторингу
├── db.js                        # Заглушка БД (у тестах — jest.mock)
├── CODE_REVIEW.md               # Звіт AI Code Review
├── package.json
├── package-lock.json
├── README.md
└── .gitignore
```

## Запуск

```bash
npm install
npm test              # усі тести
npm run test:legacy   # лише characterization tests
```

## Змінні середовища (опційно)

| Змінна           | Опис                          | За замовчуванням      |
|------------------|-------------------------------|------------------------|
| `JWT_SECRET`     | Секрет для підпису JWT        | `dev-only-change-me`   |
| `JWT_EXPIRES_IN` | Термін дії токена             | `1h`                   |

> **Примітка:** Rate limiting не реалізовано в модулі — рекомендується додати на рівні Express (`express-rate-limit`).

## Залежності

- `bcrypt`, `jsonwebtoken` — runtime
- `jest` — тестування
