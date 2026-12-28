// Встраивание XML-мапперов juice в бинарник (//go:embed).
package postgres

import (
	"embed"
	"fmt"
	"io/fs"

	"github.com/go-juicedev/juice"
)

//go:embed mappers/*.xml
var mapperFS embed.FS

// newMapperConfig компилирует встроенные XML-мапперы в конфигурацию juice.
// Функция отделена от Open, чтобы тесты без БД могли проверять корректность
// мапперов (все идентификаторы операторов резолвятся).
func newMapperConfig() (juice.Configuration, error) {
	sub, err := fs.Sub(mapperFS, "mappers")
	if err != nil {
		return nil, fmt.Errorf("postgres: mappers sub fs: %w", err)
	}
	conf, err := juice.NewXMLConfigurationWithFS(sub, "config.xml")
	if err != nil {
		return nil, fmt.Errorf("postgres: compile mappers: %w", err)
	}
	return conf, nil
}

// Канонические идентификаторы операторов (namespace.statement) —
// единое место, чтобы код и тесты не расходились.
const (
	stUserBySub              = "goauth.user.userBySub"
	stUserByEmail            = "goauth.user.userByEmail"
	stUserById               = "goauth.user.userById"
	stCreateUser             = "goauth.user.createUser"
	stSetEmailVerified       = "goauth.user.setEmailVerified"
	stSetUserVerifiedEmail   = "goauth.user.setUserVerifiedEmail"
	stUpdatePasswordHash     = "goauth.user.updatePasswordHash"
	stClaimUnverifiedUser    = "goauth.user.claimUnverifiedUser"
	stSoftDeleteUser         = "goauth.user.softDeleteUser"
	stTOTPRegisterFailure    = "goauth.user.totpRegisterFailure"
	stTOTPClearFailures      = "goauth.user.totpClearFailures"
	stTOTPUpdateTimestep     = "goauth.user.totpUpdateLastTimestep"
	stTOTPSetSecret          = "goauth.user.totpSetSecret"
	stTOTPEnable             = "goauth.user.totpEnable"
	stTOTPDisable            = "goauth.user.totpDisable"
	stBackupCodeConsume      = "goauth.user.backupCodeConsume"
	stBackupCodeInsert       = "goauth.user.backupCodeInsert"
	stBackupCodeDeleteByUser = "goauth.user.backupCodeDeleteByUser"
	stEmailTokenInsert       = "goauth.user.emailTokenInsert"
	stEmailTokenConsume      = "goauth.user.emailTokenConsume"
	stEmailTokenRevokeByUser = "goauth.user.emailTokenRevokeByUser"
	stEmailTokenCleanup      = "goauth.user.emailTokenCleanupExpired"

	stSessionInsert       = "goauth.session.sessionInsert"
	stSessionByTokenHash  = "goauth.session.sessionByTokenHash"
	stSessionRotate       = "goauth.session.sessionRotate"
	stSessionDeleteByUser = "goauth.session.sessionDeleteByUser"
	stSessionCleanup      = "goauth.session.sessionCleanupExpired"
	stRefreshInsert       = "goauth.session.refreshInsert"
	stRefreshByHashLock   = "goauth.session.refreshByHashLock"
	stRefreshMarkReplaced = "goauth.session.refreshMarkReplaced"
	stRefreshRevokeByHash = "goauth.session.refreshRevokeByHash"
	stRefreshRevokeFamily = "goauth.session.refreshRevokeFamily"
	stRefreshRevokeByUser = "goauth.session.refreshRevokeByUser"
	stRefreshCleanup      = "goauth.session.refreshCleanupExpired"

	stClientByID              = "goauth.oidc.clientByID"
	stClientUpsert            = "goauth.oidc.clientUpsert"
	stSigningKeyActive        = "goauth.oidc.signingKeyActive"
	stSigningKeys             = "goauth.oidc.signingKeys"
	stSigningKeyInsert        = "goauth.oidc.signingKeyInsert"
	stSigningKeyLock          = "goauth.oidc.signingKeyAdvisoryLock"
	stSigningKeyRetire        = "goauth.oidc.signingKeyRetire"
	stSigningKeyRetireExpired = "goauth.oidc.signingKeyRetireExpired"
	stAuthCodeInsert          = "goauth.oidc.authCodeInsert"
	stAuthCodeConsume         = "goauth.oidc.authCodeConsume"
	stAuthCodeCleanup         = "goauth.oidc.authCodeCleanupExpired"
	stStateInsert             = "goauth.oidc.ephemeralStateInsert"
	stStateConsume            = "goauth.oidc.ephemeralStateConsume"
	stStateCleanup            = "goauth.oidc.ephemeralStateCleanupExpired"

	stStateUpsert          = "goauth.runtime.stateUpsert"
	stStateGet             = "goauth.runtime.stateGet"
	stStateDelete          = "goauth.runtime.stateDelete"
	stStateDeleteBySubject = "goauth.runtime.stateDeleteBySubject"
	stStateDeleteByFamily  = "goauth.runtime.stateDeleteByFamily"
	stStateCleanupUpdated  = "goauth.runtime.stateCleanupUpdated"
	stFederatedLink        = "goauth.runtime.federatedLink"
	stFederatedUser        = "goauth.runtime.federatedUser"
	stSessionTouch         = "goauth.runtime.sessionTouchLastSeen"
	stSessionRevokeByHash  = "goauth.runtime.sessionRevokeByHash"
)
