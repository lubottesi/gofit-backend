# GoFit API

Authentication backend for GoFit: user registration and login against MongoDB, with passwords hashed with bcrypt and sessions handled by JWT.

## Stack

- Node.js
- Express 5
- MongoDB Atlas + Mongoose
- bcrypt (password hashing)
- jsonwebtoken (JWT auth)
- nodemon (dev server)

## Endpoints

| Method | Route       | Description                                              |
|--------|-------------|----------------------------------------------------------|
| POST   | `/register` | Creates a user from `{ email, password }`                |
| POST   | `/login`    | Returns a JWT (valid for 1 hour) and the user id         |
| GET    | `/profile`  | Protected - requires `Authorization: Bearer <token>`     |

## Running locally

Set your own MongoDB connection string and JWT secret in `server.js` (`MONGODB_URI` and `JWT_SECRET`), then:

```bash
npm install
npm run dev
```

The API runs at http://localhost:3001.
