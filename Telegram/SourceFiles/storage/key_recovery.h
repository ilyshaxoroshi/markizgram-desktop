/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#pragma once

#include <QtCore/QByteArray>
#include <QtCore/QString>

namespace Storage::KeyRecovery {

struct Package final {
	QByteArray salt;
	QByteArray keyEncrypted;
	QByteArray infoEncrypted;
};

enum class Status : uchar {
	Ok,
	NotFound,
	Corrupted,
	WrongPassphrase,
};

struct ReadResult final {
	Status status = Status::Corrupted;
	Package package;
};

constexpr auto kMinPassphraseLength = 12;

[[nodiscard]] QString DefaultName();
[[nodiscard]] QString GenerateKey();

[[nodiscard]] bool Write(
	const Package &package,
	const QString &passphrase,
	const QString &name,
	const QString &basePath);
[[nodiscard]] ReadResult Read(
	const QString &passphrase,
	const QString &name,
	const QString &basePath);

// Refresh the account list so later-added accounts stay recoverable.
[[nodiscard]] bool UpdateInfo(
	const QString &name,
	const QString &basePath,
	const QByteArray &infoEncrypted);

} // namespace Storage::KeyRecovery
