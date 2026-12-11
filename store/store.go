// Package store — driver-free интерфейсы хранилища (UserStore, ClientStore,
// SessionStore, EphemeralStore, KeyStore, EmailTokenStore) и их модели.
// Интерфейсы объявляются у потребителя; реализация для PostgreSQL —
// в store/postgres. Публичный пакет; реализация — этап 2.
package store
