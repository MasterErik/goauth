// Package crypto — внутренние криптографические примитивы: PHC argon2id
// для паролей (с семафором и лимитом длины входа), AES-GCM конверт
// version|key_id|nonce|ct с AAD и HKDF-субключи по назначениям.
// Не публикуется наружу; потребители — broker/oidc внутри модуля.
package crypto
