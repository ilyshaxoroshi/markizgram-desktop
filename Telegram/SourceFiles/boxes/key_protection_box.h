/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#pragma once

#include "ui/layers/generic_box.h"

namespace Storage {
class Domain;
enum class KeyProtectionStatus : uchar;
} // namespace Storage

namespace KeyProtection {

inline constexpr auto kOfferDismissedKey = "key_protection_offer_dismissed";

[[nodiscard]] object_ptr<Ui::GenericBox> MakeLockedBox(
	not_null<Storage::Domain*> domain,
	Storage::KeyProtectionStatus status,
	Fn<void()> restarted);

[[nodiscard]] object_ptr<Ui::GenericBox> MakeOfferBox(
	not_null<Storage::Domain*> domain);

} // namespace KeyProtection
