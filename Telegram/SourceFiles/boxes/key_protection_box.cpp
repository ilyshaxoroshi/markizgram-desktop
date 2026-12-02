/*
This file is part of Telegram Desktop,
the official desktop application for the Telegram messaging service.

For license and copyright information please follow this link:
https://github.com/telegramdesktop/tdesktop/blob/master/LEGAL
*/
#include "boxes/key_protection_box.h"

#include "boxes/abstract_box.h" // Ui::show().
#include "core/application.h"
#include "storage/key_recovery.h"
#include "storage/localstorage.h"
#include "storage/storage_domain.h"
#include "ui/layers/generic_box.h"
#include "ui/toast/toast.h"
#include "ui/widgets/buttons.h"
#include "ui/widgets/fields/input_field.h"
#include "ui/widgets/labels.h"
#include "styles/style_boxes.h"
#include "styles/style_layers.h"
#include "styles/style_widgets.h"

#include <QtGui/QClipboard>
#include <QtGui/QGuiApplication>
#include <QtWidgets/QFileDialog>

namespace KeyProtection {
namespace {

[[nodiscard]] QString StatusText(Storage::KeyProtectionStatus status) {
	using Status = Storage::KeyProtectionStatus;
	switch (status) {
	case Status::WrongUser:
		return u"Данные привязаны к другой учётной записи Windows. "
			"Восстановить их можно только ключом восстановления, "
			"который был создан при включении защиты."_q;
	case Status::WrongDevice:
		return u"Данные привязаны к другому компьютеру. "
			"Восстановить их можно только ключом восстановления, "
			"который был создан при включении защиты."_q;
	case Status::Corrupted:
		return u"Файл ключей повреждён или создан другой версией "
			"MarkizGram. Исходный файл не изменялся."_q;
	case Status::Unavailable:
		return u"Защита данных Windows сейчас недоступна. "
			"Данные не удалены, попробуйте запустить приложение ещё раз."_q;
	case Status::Legacy:
	case Status::Protected:
		break;
	}
	return u"Не удалось разблокировать локальные данные."_q;
}

void ShowRestorePrompt(
		not_null<Storage::Domain*> domain,
		Fn<void()> restarted) {
	const auto path = QFileDialog::getOpenFileName(
		nullptr,
		u"Ключ восстановления MarkizGram"_q,
		domain->dataPath(),
		u"Recovery files (*.recoverys *.recovery);;All files (*)"_q);
	if (path.isEmpty()) {
		return;
	}
	Ui::show(Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Ключ восстановления"_q));
		box->addRow(object_ptr<Ui::FlatLabel>(
			box,
			rpl::single(u"Введите ключ, сохранённый при включении защиты."_q),
			st::boxLabel));

		auto field = object_ptr<Ui::InputField>(
			box,
			st::defaultInputField,
			rpl::single(u"Ключ восстановления"_q));
		const auto raw = field.data();
		box->addRow(std::move(field));

		box->addButton(rpl::single(u"Восстановить"_q), [=] {
			const auto key = raw->getLastText().trimmed();
			if (domain->restoreFromRecovery(path, key)) {
				box->closeBox();
				restarted();
			} else {
				raw->showError();
				Ui::Toast::Show(u"Не удалось восстановить данные."_q);
			}
		});
		box->addButton(rpl::single(u"Отмена"_q), [=] {
			box->closeBox();
		});
	}));
}

} // namespace

object_ptr<Ui::GenericBox> MakeLockedBox(
		not_null<Storage::Domain*> domain,
		Storage::KeyProtectionStatus status,
		Fn<void()> restarted) {
	return Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Защита данных"_q));
		box->addRow(object_ptr<Ui::FlatLabel>(
			box,
			rpl::single(StatusText(status)),
			st::boxLabel));
		box->addRow(object_ptr<Ui::FlatLabel>(
			box,
			rpl::single(u"Папка данных: "_q + domain->dataPath()),
			st::boxLabel));

		box->addButton(rpl::single(u"Восстановить из файла"_q), [=] {
			ShowRestorePrompt(domain, restarted);
		});
		box->addButton(rpl::single(u"Выйти из аккаунтов"_q), [=] {
			Ui::show(Box([=](not_null<Ui::GenericBox*> confirm) {
				confirm->setTitle(rpl::single(u"Выйти из аккаунтов?"_q));
				confirm->addRow(object_ptr<Ui::FlatLabel>(
					confirm,
					rpl::single(u"Текущие файлы будут сохранены в отдельной "
						"папке, но аккаунты потребуется добавить заново."_q),
					st::boxLabel));
				confirm->addButton(rpl::single(u"Выйти"_q), [=] {
					confirm->closeBox();
					box->closeBox();
					domain->resetKeyProtectionData();
					restarted();
				});
				confirm->addButton(rpl::single(u"Отмена"_q), [=] {
					confirm->closeBox();
				});
			}));
		});
		box->addButton(rpl::single(u"Закрыть"_q), [=] {
			box->closeBox();
			Core::Quit();
		});
	});
}

object_ptr<Ui::GenericBox> MakeOfferBox(not_null<Storage::Domain*> domain) {
	return Box([=](not_null<Ui::GenericBox*> box) {
		box->setTitle(rpl::single(u"Защитить данные аккаунтов?"_q));
		box->addRow(object_ptr<Ui::FlatLabel>(
			box,
			rpl::single(u"Ключ доступа к локальным данным можно привязать "
				"к вашей учётной записи Windows. Это не защищает от программ, "
				"запущенных от вашего имени, но усложняет копирование данных "
				"другим пользователем компьютера."_q),
			st::boxLabel));

		box->addButton(rpl::single(u"Включить защиту"_q), [=] {
			box->closeBox();
			const auto key = Storage::KeyRecovery::GenerateKey();
			Ui::show(Box([=](not_null<Ui::GenericBox*> reveal) {
				reveal->setTitle(rpl::single(u"Ключ восстановления"_q));
				reveal->addRow(object_ptr<Ui::FlatLabel>(
					reveal,
					rpl::single(u"Сохраните этот ключ в надёжном месте. "
						"Без него восстановить аккаунты после переустановки "
						"Windows или смены учётной записи не получится."_q),
					st::boxLabel));
				reveal->addRow(object_ptr<Ui::FlatLabel>(
					reveal,
					rpl::single(key),
					st::boxLabel));
				reveal->addButton(rpl::single(u"Скопировать ключ"_q), [=] {
					QGuiApplication::clipboard()->setText(key);
					Ui::Toast::Show(u"Ключ скопирован."_q);
				});
				reveal->addButton(rpl::single(u"Я сохранил ключ"_q), [=] {
					reveal->closeBox();
					Ui::Toast::Show(domain->enableKeyProtection(key)
						? u"Защита включена."_q
						: u"Не удалось включить защиту."_q);
				});
				reveal->addButton(rpl::single(u"Отмена"_q), [=] {
					reveal->closeBox();
				});
			}));
		});
		box->addButton(rpl::single(u"Не сейчас"_q), [=] {
			Core::App().settings().writePref<bool>(kOfferDismissedKey, true);
			Local::writeSettings();
			box->closeBox();
		});
	});
}

} // namespace KeyProtection
