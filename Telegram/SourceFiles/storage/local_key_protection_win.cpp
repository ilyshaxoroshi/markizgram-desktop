/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#include "storage/local_key_protection.h"

#ifdef Q_OS_WIN

#include "logs.h"

#include <QtCore/QCryptographicHash>
#include <QtCore/QSettings>

#include <windows.h>
#include <dpapi.h>

#include <array>

namespace Storage::KeyProtection {
namespace {

constexpr auto kEntropyPrefix = "MarkizGram local key protection v1";
constexpr auto kMaxBlobSize = 4096;
constexpr auto kIdentityPrefix = "MarkizGram identity v1";

[[nodiscard]] DATA_BLOB ToBlob(const QByteArray &data) {
	return {
		.cbData = DWORD(data.size()),
		.pbData = reinterpret_cast<BYTE*>(const_cast<char*>(data.constData())),
	};
}

[[nodiscard]] QByteArray Entropy(const QByteArray &salt) {
	return QByteArray(kEntropyPrefix).append(salt);
}

[[nodiscard]] QString HashIdentity(const QString &value) {
	if (value.isEmpty()) {
		return QString();
	}
	return QString::fromLatin1(QCryptographicHash::hash(
		QByteArray(kIdentityPrefix).append(value.toUtf8()),
		QCryptographicHash::Sha1).toHex());
}

[[nodiscard]] QString CurrentUserName() {
	auto name = std::array<WCHAR, 256>{};
	auto size = DWORD(int(name.size()));
	return GetUserNameW(name.data(), &size)
		? QString::fromWCharArray(name.data(), int(size) - 1)
		: QString();
}

[[nodiscard]] QString CurrentMachineGuid() {
	auto settings = QSettings(
		u"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Cryptography"_q,
		QSettings::NativeFormat);
	return settings.value(u"MachineGuid"_q).toString();
}

} // namespace

bool Available() {
	return true;
}

Identity CurrentIdentity() {
	return {
		.user = HashIdentity(CurrentUserName()),
		.machine = HashIdentity(CurrentMachineGuid()),
	};
}

QByteArray Protect(const QByteArray &data, const QByteArray &salt) {
	if (data.isEmpty() || salt.isEmpty()) {
		return {};
	}
	const auto entropy = Entropy(salt);
	auto input = ToBlob(data);
	auto entropyBlob = ToBlob(entropy);
	auto output = DATA_BLOB();
	if (!CryptProtectData(
			&input,
			nullptr,
			&entropyBlob,
			nullptr,
			nullptr,
			CRYPTPROTECT_UI_FORBIDDEN,
			&output)) {
		LOG(("Key Protection Error: CryptProtectData failed, %1"
			).arg(GetLastError()));
		return {};
	}
	auto result = QByteArray(
		reinterpret_cast<const char*>(output.pbData),
		int(output.cbData));
	LocalFree(output.pbData);
	return result;
}

UnprotectResult Unprotect(const QByteArray &blob, const QByteArray &salt) {
	if (blob.isEmpty() || salt.isEmpty()) {
		return { UnprotectStatus::Failed, {} };
	} else if (blob.size() > kMaxBlobSize) {
		return { UnprotectStatus::Failed, {} };
	}
	const auto entropy = Entropy(salt);
	auto input = ToBlob(blob);
	auto entropyBlob = ToBlob(entropy);
	auto output = DATA_BLOB();
	if (!CryptUnprotectData(
			&input,
			nullptr,
			&entropyBlob,
			nullptr,
			nullptr,
			CRYPTPROTECT_UI_FORBIDDEN,
			&output)) {
		LOG(("Key Protection Error: CryptUnprotectData failed, %1"
			).arg(GetLastError()));
		return { UnprotectStatus::Failed, {} };
	}
	auto result = QByteArray(
		reinterpret_cast<const char*>(output.pbData),
		int(output.cbData));
	SecureZeroMemory(output.pbData, output.cbData);
	LocalFree(output.pbData);
	return { UnprotectStatus::Ok, std::move(result) };
}

} // namespace Storage::KeyProtection

#endif // Q_OS_WIN
