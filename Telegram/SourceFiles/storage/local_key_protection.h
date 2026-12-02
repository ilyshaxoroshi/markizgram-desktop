/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#pragma once

#include <QtCore/QByteArray>
#include <QtCore/QString>

namespace Storage::KeyProtection {

enum class Mode : uchar {
	Legacy = 0,
	DpapiUser = 1,
};

enum class UnprotectStatus : uchar {
	Ok,
	Unavailable,
	Failed,
};

struct Identity final {
	QString user;
	QString machine;
};

struct UnprotectResult final {
	UnprotectStatus status = UnprotectStatus::Failed;
	QByteArray data;
};

[[nodiscard]] bool Available();
[[nodiscard]] Identity CurrentIdentity();
[[nodiscard]] QByteArray Protect(
	const QByteArray &data,
	const QByteArray &salt);
[[nodiscard]] UnprotectResult Unprotect(
	const QByteArray &blob,
	const QByteArray &salt);

} // namespace Storage::KeyProtection
