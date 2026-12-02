/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#include "storage/key_recovery.h"

#include "config.h"
#include "base/random.h"
#include "storage/details/storage_file_utilities.h"

#include <QtCore/QDataStream>

namespace Storage::KeyRecovery {

using namespace details;

namespace {

constexpr auto kMarker = "MKR2";
constexpr auto kKeyLength = 24;
constexpr auto kAlphabet = "abcdefghijkmnpqrstuvwxyz23456789";

[[nodiscard]] QByteArray SerializeInner(const Package &package) {
	auto result = QByteArray();
	auto stream = QDataStream(&result, QIODevice::WriteOnly);
	stream.setVersion(QDataStream::Qt_5_1);
	stream << package.salt << package.keyEncrypted;
	return result;
}

[[nodiscard]] Package DeserializeInner(const QByteArray &data, bool *ok) {
	auto stream = QDataStream(data);
	stream.setVersion(QDataStream::Qt_5_1);
	auto result = Package();
	stream >> result.salt >> result.keyEncrypted;
	*ok = (stream.status() == QDataStream::Ok)
		&& (result.salt.size() == LocalEncryptSaltSize)
		&& !result.keyEncrypted.isEmpty();
	return result;
}

[[nodiscard]] QByteArray EncryptInner(
		const Package &package,
		const MTP::AuthKeyPtr &key) {
	const auto payload = SerializeInner(package);
	auto inner = EncryptedDescriptor(uint32(payload.size()));
	inner.stream.writeRawData(payload.constData(), payload.size());
	return PrepareEncrypted(inner, key);
}

} // namespace

QString DefaultName() {
	return u"key_datas.recovery"_q;
}

QString GenerateKey() {
	auto bytes = QByteArray(kKeyLength, Qt::Uninitialized);
	base::RandomFill(bytes.data(), bytes.size());
	for (auto &byte : bytes) {
		byte = kAlphabet[uchar(byte) % (sizeof(kAlphabet) - 1)];
	}
	return QString::fromLatin1(bytes);
}

bool Write(
		const Package &package,
		const QString &passphrase,
		const QString &name,
		const QString &basePath) {
	if (passphrase.size() < kMinPassphraseLength) {
		return false;
	} else if (package.salt.size() != LocalEncryptSaltSize) {
		return false;
	} else if (package.infoEncrypted.isEmpty()) {
		return false;
	}
	auto salt = QByteArray(LocalEncryptSaltSize, Qt::Uninitialized);
	base::RandomFill(salt.data(), salt.size());

	const auto key = CreateLocalKey(passphrase.toUtf8(), salt);
	const auto encrypted = EncryptInner(package, key);

	{
		auto file = FileWriteDescriptor(name, basePath, true);
		file.writeData(QByteArray(kMarker));
		file.writeData(salt);
		file.writeData(encrypted);
		file.writeData(package.infoEncrypted);
	}

	const auto check = Read(passphrase, name, basePath);
	return (check.status == Status::Ok)
		&& (check.package.salt == package.salt)
		&& (check.package.keyEncrypted == package.keyEncrypted)
		&& (check.package.infoEncrypted == package.infoEncrypted);
}

ReadResult Read(
		const QString &passphrase,
		const QString &name,
		const QString &basePath) {
	auto file = FileReadDescriptor();
	auto fileStatus = ReadFileStatus::NotFound;
	if (!ReadFile(file, name, basePath, &fileStatus)) {
		return {
			(fileStatus == ReadFileStatus::NotFound)
				? Status::NotFound
				: Status::Corrupted,
			{},
		};
	}

	auto marker = QByteArray();
	auto salt = QByteArray();
	auto encrypted = QByteArray();
	auto infoEncrypted = QByteArray();
	file.stream >> marker >> salt >> encrypted >> infoEncrypted;
	if (file.stream.status() != QDataStream::Ok
		|| marker != QByteArray(kMarker)
		|| salt.size() != LocalEncryptSaltSize
		|| encrypted.isEmpty()
		|| infoEncrypted.isEmpty()) {
		return { Status::Corrupted, {} };
	} else if (passphrase.size() < kMinPassphraseLength) {
		return { Status::WrongPassphrase, {} };
	}

	const auto key = CreateLocalKey(passphrase.toUtf8(), salt);
	auto inner = EncryptedDescriptor();
	if (!DecryptLocal(inner, encrypted, key)) {
		return { Status::WrongPassphrase, {} };
	}

	auto ok = false;
	auto package = DeserializeInner(inner.data.mid(sizeof(uint32)), &ok);
	if (!ok) {
		return { Status::Corrupted, {} };
	}
	package.infoEncrypted = infoEncrypted;
	return { Status::Ok, std::move(package) };
}

bool UpdateInfo(
		const QString &name,
		const QString &basePath,
		const QByteArray &infoEncrypted) {
	if (infoEncrypted.isEmpty()) {
		return false;
	}
	auto file = FileReadDescriptor();
	if (!ReadFile(file, name, basePath)) {
		return false;
	}
	auto marker = QByteArray();
	auto salt = QByteArray();
	auto encrypted = QByteArray();
	auto oldInfoEncrypted = QByteArray();
	file.stream >> marker >> salt >> encrypted >> oldInfoEncrypted;
	if (file.stream.status() != QDataStream::Ok
		|| marker != QByteArray(kMarker)
		|| salt.size() != LocalEncryptSaltSize
		|| encrypted.isEmpty()) {
		return false;
	} else if (oldInfoEncrypted == infoEncrypted) {
		return true;
	}

	{
		auto out = FileWriteDescriptor(name, basePath, true);
		out.writeData(marker);
		out.writeData(salt);
		out.writeData(encrypted);
		out.writeData(infoEncrypted);
	}

	auto check = FileReadDescriptor();
	if (!ReadFile(check, name, basePath)) {
		return false;
	}
	auto markerCheck = QByteArray();
	auto saltCheck = QByteArray();
	auto encryptedCheck = QByteArray();
	auto infoCheck = QByteArray();
	check.stream >> markerCheck >> saltCheck >> encryptedCheck >> infoCheck;
	return (markerCheck == marker)
		&& (saltCheck == salt)
		&& (encryptedCheck == encrypted)
		&& (infoCheck == infoEncrypted);
}

} // namespace Storage::KeyRecovery
