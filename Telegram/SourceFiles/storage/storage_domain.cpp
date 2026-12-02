/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#include "storage/storage_domain.h"

#include "core/version.h"
#include "core/launcher.h"
#include "storage/details/storage_file_utilities.h"
#include "storage/key_recovery.h"
#include "storage/local_key_protection.h"
#include "storage/serialize_common.h"
#include "mtproto/mtproto_config.h"
#include "mtproto/mtproto_auth_key.h"
#include "main/main_domain.h"
#include "main/main_account.h"
#include "base/random.h"

#include <QtCore/QDateTime>
#include <QtCore/QDir>
#include <QtCore/QFile>
#include <QtCore/QFileInfo>

#include <cstring>

namespace Storage {
namespace {

using namespace details;

constexpr auto kProtectionMarker = "MKG1";
constexpr auto kProtectSaltSize = 32;

[[nodiscard]] QString BaseGlobalPath() {
	return cWorkingDir() + u"tdata/"_q;
}

[[nodiscard]] QString ComputeKeyName(const QString &dataName) {
	// We dropped old test authorizations when migrated to multi auth.
	//return "key_" + dataName + (cTestMode() ? "[test]" : "");
	return "key_" + dataName;
}

[[nodiscard]] QString Timestamp() {
	return QDateTime::currentDateTime().toString(u"yyyyMMdd-hhmmss"_q);
}

[[nodiscard]] bool MatchesProtectionMarker(const QByteArray &value) {
	return (value == QByteArray(kProtectionMarker));
}

} // namespace

Domain::Domain(not_null<Main::Domain*> owner, const QString &dataName)
: _owner(owner)
, _dataName(dataName) {
}

Domain::~Domain() = default;

StartResult Domain::start(const QByteArray &passcode) {
	const auto modern = startModern(passcode);
	if (modern == StartModernResult::Success) {
		if (_oldVersion < AppVersion) {
			writeAccounts();
		}
		return StartResult::Success;
	} else if (modern == StartModernResult::IncorrectPasscode) {
		return StartResult::IncorrectPasscode;
	} else if (modern == StartModernResult::Failed
		|| modern == StartModernResult::KeyProtectionFailed) {
		// Never start from scratch on a read or decryption failure.
		return StartResult::KeyProtectionFailed;
	}
	auto legacy = std::make_unique<Main::Account>(_owner, _dataName, 0);
	const auto result = legacy->legacyStart(passcode);
	if (result == StartResult::Success) {
		_oldVersion = legacy->local().oldMapVersion();
		startWithSingleAccount(passcode, std::move(legacy));
	}
	return result;
}

void Domain::startAdded(
		not_null<Main::Account*> account,
		std::unique_ptr<MTP::Config> config) {
	Expects(_localKey != nullptr);

	account->prepareToStartAdded(_localKey);
	account->start(std::move(config));
}

void Domain::startWithSingleAccount(
		const QByteArray &passcode,
		std::unique_ptr<Main::Account> account) {
	Expects(account != nullptr);

	if (auto localKey = account->local().peekLegacyLocalKey()) {
		_localKey = std::move(localKey);
		encryptLocalKey(passcode);
		account->start(nullptr);
	} else {
		generateLocalKey();
		account->start(account->prepareToStart(_localKey));
	}
	_owner->accountAddedInStorage(Main::Domain::AccountWithIndex{
		.account = std::move(account)
	});
	writeAccounts();
}

void Domain::generateLocalKey() {
	Expects(_localKey == nullptr);
	Expects(_passcodeKeySalt.isEmpty());
	Expects(_passcodeKeyEncrypted.isEmpty());

	auto pass = QByteArray(MTP::AuthKey::kSize, Qt::Uninitialized);
	auto salt = QByteArray(LocalEncryptSaltSize, Qt::Uninitialized);
	base::RandomFill(pass.data(), pass.size());
	base::RandomFill(salt.data(), salt.size());
	_localKey = CreateLocalKey(pass, salt);

	encryptLocalKey(QByteArray());
}

void Domain::encryptLocalKey(const QByteArray &passcode) {
	_passcodeKeySalt.resize(LocalEncryptSaltSize);
	base::RandomFill(_passcodeKeySalt.data(), _passcodeKeySalt.size());
	_passcodeKey = CreateLocalKey(passcode, _passcodeKeySalt);

	EncryptedDescriptor passKeyData(MTP::AuthKey::kSize);
	_localKey->write(passKeyData.stream);
	_passcodeKeyEncrypted = PrepareEncrypted(passKeyData, _passcodeKey);
	_hasLocalPasscode = !passcode.isEmpty();
}

Domain::StartModernResult Domain::startModern(
		const QByteArray &passcode) {
	const auto name = ComputeKeyName(_dataName);
	const auto path = BaseGlobalPath();

	FileReadDescriptor keyData;
	auto fileStatus = ReadFileStatus::NotFound;
	if (!ReadFile(keyData, name, path, &fileStatus)) {
		if (fileStatus == ReadFileStatus::NotFound) {
			const auto recovery = path
				+ KeyRecovery::DefaultName()
				+ u"s"_q;
			if (QFileInfo::exists(recovery)) {
				LOG(("App Error: key data is missing, but a recovery "
					"package exists."));
				_keyProtectionStatus = KeyProtectionStatus::Corrupted;
				return StartModernResult::KeyProtectionFailed;
			}
			return StartModernResult::Empty;
		}
		LOG(("App Error: could not read key data, status: %1"
			).arg(int(fileStatus)));
		_keyProtectionStatus = KeyProtectionStatus::Corrupted;
		return StartModernResult::KeyProtectionFailed;
	}
	LOG(("App Info: reading accounts info..."));

	const auto readAccounts = [&](
			const QByteArray &infoEncrypted) -> StartModernResult {
		EncryptedDescriptor info;
		if (!DecryptLocal(info, infoEncrypted, _localKey)) {
			LOG(("App Error: could not decrypt info."));
			_keyProtectionStatus = KeyProtectionStatus::Corrupted;
			return StartModernResult::KeyProtectionFailed;
		}
		LOG(("App Info: reading encrypted info..."));
		auto count = qint32();
		info.stream >> count;
		if (count <= 0 || count > Main::Domain::kPremiumMaxAccounts) {
			LOG(("App Error: bad accounts count: %1").arg(count));
			_keyProtectionStatus = KeyProtectionStatus::Corrupted;
			return StartModernResult::KeyProtectionFailed;
		}

		auto tried = base::flat_set<int>();
		auto sessions = base::flat_set<uint64>();
		auto active = 0;
		for (auto i = 0; i != count; ++i) {
			auto index = qint32();
			info.stream >> index;
			if (index >= 0
				&& index < Main::Domain::kPremiumMaxAccounts
				&& tried.emplace(index).second) {
				auto account = std::make_unique<Main::Account>(
					_owner,
					_dataName,
					index);
				auto config = account->prepareToStart(_localKey);
				const auto sessionId = account->willHaveSessionUniqueId(
					config.get());
				if (!sessions.contains(sessionId)
					&& (sessionId != 0 || (sessions.empty() && i + 1 == count))) {
					if (sessions.empty()) {
						active = index;
					}
					account->start(std::move(config));
					_owner->accountAddedInStorage({
						.index = index,
						.account = std::move(account)
					});
					sessions.emplace(sessionId);
				}
			}
		}
		if (sessions.empty()) {
			LOG(("App Error: no accounts read."));
			_keyProtectionStatus = KeyProtectionStatus::Corrupted;
			return StartModernResult::KeyProtectionFailed;
		}

		if (!info.stream.atEnd()) {
			info.stream >> active;
		}
		_owner->activateFromStorage(active);

		Ensures(!sessions.empty());
		return StartModernResult::Success;
	};

	QByteArray marker;
	keyData.stream >> marker;
	if (!CheckStreamStatus(keyData.stream)) {
		_keyProtectionStatus = KeyProtectionStatus::Corrupted;
		return StartModernResult::KeyProtectionFailed;
	}
	_oldVersion = keyData.version;

	if (MatchesProtectionMarker(marker)) {
		QByteArray mode, userTag, machineTag, protectSalt, blob, infoEncrypted;
		keyData.stream
			>> mode
			>> userTag
			>> machineTag
			>> protectSalt
			>> blob
			>> infoEncrypted;
		if (!CheckStreamStatus(keyData.stream)
			|| mode.size() != 1
			|| uchar(mode.at(0)) != uchar(KeyProtection::Mode::DpapiUser)
			|| protectSalt.size() != kProtectSaltSize
			|| blob.isEmpty()
			|| infoEncrypted.isEmpty()) {
			LOG(("App Error: bad protected key file."));
			_keyProtectionStatus = KeyProtectionStatus::Corrupted;
			return StartModernResult::KeyProtectionFailed;
		}
		_keyProtectUserTag = QString::fromUtf8(userTag);
		_keyProtectMachineTag = QString::fromUtf8(machineTag);
		_keyProtectSalt = protectSalt;
		_keyProtectBlob = blob;

		if (!KeyProtection::Available()) {
			_keyProtectionStatus = KeyProtectionStatus::Unavailable;
			return StartModernResult::KeyProtectionFailed;
		}
		const auto unprotected = KeyProtection::Unprotect(blob, protectSalt);
		if (unprotected.status == KeyProtection::UnprotectStatus::Unavailable) {
			_keyProtectionStatus = KeyProtectionStatus::Unavailable;
			return StartModernResult::KeyProtectionFailed;
		} else if (unprotected.status != KeyProtection::UnprotectStatus::Ok) {
			const auto identity = KeyProtection::CurrentIdentity();
			_keyProtectionStatus = (identity.user != _keyProtectUserTag)
				? KeyProtectionStatus::WrongUser
				: (identity.machine != _keyProtectMachineTag)
				? KeyProtectionStatus::WrongDevice
				: KeyProtectionStatus::Corrupted;
			LOG(("App Error: could not unprotect local key, status: %1"
				).arg(int(_keyProtectionStatus)));
			return StartModernResult::KeyProtectionFailed;
		} else if (unprotected.data.size() != MTP::AuthKey::kSize) {
			LOG(("App Error: bad unprotected local key size: %1"
				).arg(unprotected.data.size()));
			_keyProtectionStatus = KeyProtectionStatus::Corrupted;
			return StartModernResult::KeyProtectionFailed;
		}

		auto key = MTP::AuthKey::Data{};
		memcpy(key.data(), unprotected.data.constData(), MTP::AuthKey::kSize);
		_localKey = std::make_shared<MTP::AuthKey>(key);
		_keyProtectionStatus = KeyProtectionStatus::Protected;
		_hasLocalPasscode = false;

		const auto result = readAccounts(infoEncrypted);
		if (result == StartModernResult::Success
			&& !KeyRecovery::UpdateInfo(
				KeyRecovery::DefaultName(),
				path,
				infoEncrypted)) {
			LOG(("App Error: could not refresh key recovery package."));
		}
		return result;
	}

	const auto &salt = marker;
	QByteArray keyEncrypted, infoEncrypted;
	keyData.stream >> keyEncrypted >> infoEncrypted;
	if (!CheckStreamStatus(keyData.stream)) {
		_keyProtectionStatus = KeyProtectionStatus::Corrupted;
		return StartModernResult::KeyProtectionFailed;
	}
	if (salt.size() != LocalEncryptSaltSize) {
		LOG(("App Error: bad salt in info file, size: %1").arg(salt.size()));
		_keyProtectionStatus = KeyProtectionStatus::Corrupted;
		return StartModernResult::KeyProtectionFailed;
	}
	_passcodeKey = CreateLocalKey(passcode, salt);

	EncryptedDescriptor keyInnerData;
	if (!DecryptLocal(keyInnerData, keyEncrypted, _passcodeKey)) {
		LOG(("App Info: could not decrypt pass-protected key from info file, "
			"maybe bad password..."));
		return StartModernResult::IncorrectPasscode;
	}
	auto key = Serialize::read<MTP::AuthKey::Data>(keyInnerData.stream);
	if (keyInnerData.stream.status() != QDataStream::Ok
		|| !keyInnerData.stream.atEnd()) {
		LOG(("App Error: could not read pass-protected key from info file"));
		_keyProtectionStatus = KeyProtectionStatus::Corrupted;
		return StartModernResult::KeyProtectionFailed;
	}
	_localKey = std::make_shared<MTP::AuthKey>(key);

	_passcodeKeyEncrypted = keyEncrypted;
	_passcodeKeySalt = salt;
	_hasLocalPasscode = !passcode.isEmpty();
	_keyProtectionStatus = KeyProtectionStatus::Legacy;

	return readAccounts(infoEncrypted);
}

QByteArray Domain::serializedAccountsInfo() const {
	const auto &list = _owner->accounts();
	auto keySize = sizeof(qint32) + sizeof(qint32) * list.size();

	EncryptedDescriptor keyData(keySize);
	keyData.stream << qint32(list.size());
	for (const auto &[index, account] : list) {
		keyData.stream << qint32(index);
	}
	keyData.stream << qint32(_owner->activeForStorage());
	return PrepareEncrypted(keyData, _localKey);
}

void Domain::writeKeyFile(
		const QString &name,
		bool sync,
		const QByteArray &infoEncrypted) {
	const auto path = BaseGlobalPath();
	if (!QDir().exists(path)) {
		QDir().mkpath(path);
	}
	const auto info = infoEncrypted.isEmpty()
		? serializedAccountsInfo()
		: infoEncrypted;

	{
		FileWriteDescriptor key(name, path, sync);
		if (_keyProtectionStatus == KeyProtectionStatus::Protected) {
			key.writeData(QByteArray(kProtectionMarker));
			auto mode = QByteArray(1, Qt::Uninitialized);
			mode[0] = char(KeyProtection::Mode::DpapiUser);
			key.writeData(mode);
			key.writeData(_keyProtectUserTag.toUtf8());
			key.writeData(_keyProtectMachineTag.toUtf8());
			key.writeData(_keyProtectSalt);
			key.writeData(_keyProtectBlob);
		} else {
			key.writeData(_passcodeKeySalt);
			key.writeData(_passcodeKeyEncrypted);
		}
		key.writeData(info);
	}

	if (_keyProtectionStatus == KeyProtectionStatus::Protected
		&& !KeyRecovery::UpdateInfo(
			KeyRecovery::DefaultName(),
			path,
			info)) {
		LOG(("App Error: could not refresh key recovery package."));
	}
}

void Domain::writeAccounts() {
	Expects(!_owner->accounts().empty());

	writeKeyFile(ComputeKeyName(_dataName), false);
}

void Domain::startFromScratch() {
	startWithSingleAccount(
		QByteArray(),
		std::make_unique<Main::Account>(_owner, _dataName, 0));
}

bool Domain::checkPasscode(const QByteArray &passcode) const {
	Expects(!_passcodeKeySalt.isEmpty());
	Expects(_passcodeKey != nullptr);

	const auto checkKey = CreateLocalKey(passcode, _passcodeKeySalt);
	return checkKey->equals(_passcodeKey);
}

void Domain::setPasscode(const QByteArray &passcode) {
	Expects(_localKey != nullptr);

	if (passcode.isEmpty()) {
		if (_passcodeKeySalt.isEmpty()) {
			return;
		}
	} else {
		_keyProtectionStatus = KeyProtectionStatus::Legacy;
		_keyProtectUserTag.clear();
		_keyProtectMachineTag.clear();
		_keyProtectSalt.clear();
		_keyProtectBlob.clear();
	}
	encryptLocalKey(passcode);
	writeAccounts();

	_passcodeKeyChanged.fire({});
}

int Domain::oldVersion() const {
	return _oldVersion;
}

void Domain::clearOldVersion() {
	_oldVersion = 0;
}

rpl::producer<> Domain::localPasscodeChanged() const {
	return _passcodeKeyChanged.events();
}

bool Domain::hasLocalPasscode() const {
	return _hasLocalPasscode;
}

KeyProtectionStatus Domain::keyProtectionStatus() const {
	return _keyProtectionStatus;
}

bool Domain::canEnableKeyProtection() const {
	if (_keyProtectionStatus != KeyProtectionStatus::Legacy
		|| _hasLocalPasscode
		|| !_localKey
		|| _passcodeKeySalt.size() != LocalEncryptSaltSize
		|| !KeyProtection::Available()) {
		return false;
	}
	const auto &launcher = Core::Launcher::Instance();
	return !launcher.portable()
		&& !launcher.customWorkingDir()
		&& !launcher.noKeyProtect();
}

bool Domain::verifyProtectedKeyFile(const QByteArray &expectedInfo) const {
	auto file = FileReadDescriptor();
	if (!ReadFile(file, ComputeKeyName(_dataName), BaseGlobalPath())) {
		return false;
	}
	auto marker = QByteArray();
	file.stream >> marker;
	if (!MatchesProtectionMarker(marker)) {
		return false;
	}
	auto mode = QByteArray();
	auto userTag = QByteArray();
	auto machineTag = QByteArray();
	auto protectSalt = QByteArray();
	auto blob = QByteArray();
	auto infoEncrypted = QByteArray();
	file.stream
		>> mode
		>> userTag
		>> machineTag
		>> protectSalt
		>> blob
		>> infoEncrypted;
	if (!CheckStreamStatus(file.stream)
		|| mode.size() != 1
		|| uchar(mode.at(0)) != uchar(KeyProtection::Mode::DpapiUser)
		|| protectSalt != _keyProtectSalt
		|| infoEncrypted != expectedInfo) {
		return false;
	}
	const auto identity = KeyProtection::CurrentIdentity();
	if (identity.user != _keyProtectUserTag
		|| identity.machine != _keyProtectMachineTag) {
		return false;
	}
	const auto unprotected = KeyProtection::Unprotect(blob, protectSalt);
	if (unprotected.status != KeyProtection::UnprotectStatus::Ok
		|| unprotected.data.size() != MTP::AuthKey::kSize) {
		return false;
	}
	auto key = MTP::AuthKey::Data{};
	memcpy(key.data(), unprotected.data.constData(), MTP::AuthKey::kSize);
	const auto localKey = std::make_shared<MTP::AuthKey>(key);
	if (!localKey->equals(_localKey)) {
		return false;
	}
	auto info = EncryptedDescriptor();
	return DecryptLocal(info, infoEncrypted, localKey);
}

bool Domain::enableKeyProtection(const QString &recoveryKey) {
	if (!canEnableKeyProtection()) {
		return false;
	}
	const auto identity = KeyProtection::CurrentIdentity();
	if (identity.user.isEmpty() || identity.machine.isEmpty()) {
		return false;
	}

	auto protectSalt = QByteArray(kProtectSaltSize, Qt::Uninitialized);
	base::RandomFill(protectSalt.data(), protectSalt.size());
	auto keyData = QByteArray(MTP::AuthKey::kSize, Qt::Uninitialized);
	memcpy(keyData.data(), _localKey->data().data(), MTP::AuthKey::kSize);
	const auto blob = KeyProtection::Protect(keyData, protectSalt);
	if (blob.isEmpty()) {
		LOG(("App Error: could not protect local key."));
		return false;
	}

	const auto package = KeyRecovery::Package{
		.salt = _passcodeKeySalt,
		.keyEncrypted = _passcodeKeyEncrypted,
		.infoEncrypted = serializedAccountsInfo(),
	};
	if (!KeyRecovery::Write(
			package,
			recoveryKey,
			KeyRecovery::DefaultName(),
			BaseGlobalPath())) {
		LOG(("App Error: could not write key recovery file."));
		return false;
	}

	_keyProtectUserTag = identity.user;
	_keyProtectMachineTag = identity.machine;
	_keyProtectSalt = protectSalt;
	_keyProtectBlob = blob;
	_keyProtectionStatus = KeyProtectionStatus::Protected;

	writeKeyFile(ComputeKeyName(_dataName), true, package.infoEncrypted);
	if (verifyProtectedKeyFile(package.infoEncrypted)) {
		return true;
	}

	LOG(("App Error: could not verify protected key file, reverting."));
	_keyProtectionStatus = KeyProtectionStatus::Legacy;
	_keyProtectUserTag.clear();
	_keyProtectMachineTag.clear();
	_keyProtectSalt.clear();
	_keyProtectBlob.clear();
	writeKeyFile(ComputeKeyName(_dataName), true);
	return false;
}

bool Domain::restoreFromRecovery(
		const QString &name,
		const QString &recoveryKey) {
	const auto path = BaseGlobalPath();
	const auto imported = u"key_datas.import-"_q + Timestamp();
	if (!QFile::copy(name, path + imported + u"s"_q)) {
		LOG(("App Error: could not import recovery package."));
		return false;
	}
	const auto read = KeyRecovery::Read(recoveryKey, imported, path);
	QFile::remove(path + imported + u"s"_q);
	if (read.status != KeyRecovery::Status::Ok) {
		return false;
	}
	const auto &package = read.package;
	const auto passcodeKey = CreateLocalKey(QByteArray(), package.salt);
	auto keyInner = EncryptedDescriptor();
	if (!DecryptLocal(keyInner, package.keyEncrypted, passcodeKey)) {
		return false;
	}
	const auto key = Serialize::read<MTP::AuthKey::Data>(keyInner.stream);
	if (keyInner.stream.status() != QDataStream::Ok
		|| !keyInner.stream.atEnd()) {
		return false;
	}
	const auto localKey = std::make_shared<MTP::AuthKey>(key);
	auto info = EncryptedDescriptor();
	if (!DecryptLocal(info, package.infoEncrypted, localKey)) {
		return false;
	}
	auto count = qint32();
	info.stream >> count;
	if (count <= 0 || count > Main::Domain::kPremiumMaxAccounts) {
		return false;
	}

	const auto baseName = ComputeKeyName(_dataName);
	const auto aside = baseName
		+ u".protected-"_q
		+ Timestamp();
	if (QFileInfo::exists(path + baseName + u"s"_q)) {
		QFile::copy(path + baseName + u"s"_q, path + aside + u"s"_q);
	}
	{
		FileWriteDescriptor file(baseName, path, true);
		file.writeData(package.salt);
		file.writeData(package.keyEncrypted);
		file.writeData(package.infoEncrypted);
	}

	auto check = FileReadDescriptor();
	if (!ReadFile(check, baseName, path)) {
		return false;
	}
	auto salt = QByteArray();
	auto keyEncrypted = QByteArray();
	auto infoEncrypted = QByteArray();
	check.stream >> salt >> keyEncrypted >> infoEncrypted;
	if (salt != package.salt
		|| keyEncrypted != package.keyEncrypted
		|| infoEncrypted != package.infoEncrypted) {
		return false;
	}

	_passcodeKey = passcodeKey;
	_passcodeKeySalt = package.salt;
	_passcodeKeyEncrypted = package.keyEncrypted;
	_localKey = localKey;
	_hasLocalPasscode = false;
	_keyProtectionStatus = KeyProtectionStatus::Legacy;
	_keyProtectUserTag.clear();
	_keyProtectMachineTag.clear();
	_keyProtectSalt.clear();
	_keyProtectBlob.clear();
	return true;
}

void Domain::resetKeyProtectionData() {
	const auto path = BaseGlobalPath();
	const auto baseName = ComputeKeyName(_dataName);
	const auto aside = baseName + u".locked-"_q + Timestamp();
	for (const auto suffix : { u"s"_q, u"0"_q, u"1"_q }) {
		const auto from = path + baseName + suffix;
		if (QFileInfo::exists(from)) {
			QFile::rename(from, path + aside + suffix);
		}
	}
	const auto recovery = path + KeyRecovery::DefaultName() + u"s"_q;
	if (QFileInfo::exists(recovery)) {
		QFile::rename(
			recovery,
			path
				+ KeyRecovery::DefaultName()
				+ u".locked-"_q
				+ Timestamp()
				+ u"s"_q);
	}

	_localKey = nullptr;
	_passcodeKey = nullptr;
	_passcodeKeySalt.clear();
	_passcodeKeyEncrypted.clear();
	_keyProtectUserTag.clear();
	_keyProtectMachineTag.clear();
	_keyProtectSalt.clear();
	_keyProtectBlob.clear();
	_keyProtectionStatus = KeyProtectionStatus::Legacy;
	_hasLocalPasscode = false;
}

QString Domain::dataPath() const {
	return BaseGlobalPath();
}

} // namespace Storage
