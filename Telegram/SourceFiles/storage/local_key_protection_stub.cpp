/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#include "storage/local_key_protection.h"

#if !defined Q_OS_WIN

namespace Storage::KeyProtection {

bool Available() {
	return false;
}

Identity CurrentIdentity() {
	return {};
}

QByteArray Protect(const QByteArray &, const QByteArray &) {
	return {};
}

UnprotectResult Unprotect(const QByteArray &, const QByteArray &) {
	return { UnprotectStatus::Unavailable, {} };
}

} // namespace Storage::KeyProtection

#endif // !Q_OS_WIN
