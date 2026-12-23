// Copyright (c) 2011-present The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/walletview.h>

#include <qt/addressbookpage.h>
#include <qt/askpassphrasedialog.h>
#include <qt/clientmodel.h>
#include <qt/guiutil.h>
#include <qt/maza_hive_wallet_status.h>
#include <qt/optionsmodel.h>
#include <qt/overviewpage.h>
#include <qt/platformstyle.h>
#include <qt/receivecoinsdialog.h>
#include <qt/sendcoinsdialog.h>
#include <qt/signverifymessagedialog.h>
#include <qt/transactiontablemodel.h>
#include <qt/transactionview.h>
#include <qt/walletmodel.h>

#include <consensus/maza_hive_bct_script.h>
#include <consensus/maza_hive_bct_lookup.h>
#include <kernel/chainparams.h>
#include <interfaces/node.h>
#include <node/interface_ui.h>
#include <primitives/transaction.h>
#include <util/strencodings.h>
#include <util/translation.h>

#include <QAction>
#include <QCheckBox>
#include <QFileDialog>
#include <QHBoxLayout>
#include <QLabel>
#include <QMessageBox>
#include <QProgressDialog>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QVBoxLayout>

#include <limits>
#include <optional>

WalletView::WalletView(WalletModel* wallet_model, const PlatformStyle* _platformStyle, QWidget* parent)
    : QStackedWidget(parent),
      walletModel(wallet_model),
      platformStyle(_platformStyle)
{
    assert(walletModel);

    // Create tabs
    overviewPage = new OverviewPage(platformStyle);
    overviewPage->setWalletModel(walletModel);
    hivePage = new QWidget(this);
    QVBoxLayout *hive_layout = new QVBoxLayout(hivePage);
    QLabel *hive_title = new QLabel(tr("Maza Hive and BeeKeeper"), hivePage);
    hive_title->setObjectName(QStringLiteral("hivePageTitle"));
    hive_title->setAlignment(Qt::AlignCenter);
    hive_layout->addWidget(hive_title);
    QLabel *hive_status = new QLabel(tr("Create a wallet-owned Maza Hive BCT below, or refresh to inspect existing BCT status."), hivePage);
    hive_status->setObjectName(QStringLiteral("hivePageStatus"));
    hive_status->setWordWrap(true);
    hive_status->setAlignment(Qt::AlignCenter);
    hive_layout->addWidget(hive_status);
    auto* bee_count = new QSpinBox(hivePage);
    bee_count->setObjectName(QStringLiteral("createHiveBeeCount"));
    bee_count->setRange(1, std::numeric_limits<int>::max());
    bee_count->setValue(8);
    auto* community_contribution = new QCheckBox(tr("Pay community contribution"), hivePage);
    community_contribution->setObjectName(QStringLiteral("createHiveCommunityContribution"));
    community_contribution->setChecked(true);
    auto* create_bct = new QPushButton(tr("Create Hive BCT"), hivePage);
    create_bct->setObjectName(QStringLiteral("createHiveBctButton"));
    auto* beekeeper_enabled = new QCheckBox(tr("Enable wallet BeeKeeper mining"), hivePage);
    beekeeper_enabled->setObjectName(QStringLiteral("beeKeeperEnabled"));
    beekeeper_enabled->setChecked(walletModel->wallet().isBeeKeeperEnabled());
    beekeeper_enabled->setEnabled(walletModel->getEncryptionStatus() != WalletModel::Locked);
    hive_layout->addWidget(beekeeper_enabled, 0, Qt::AlignHCenter);
    auto* create_controls = new QHBoxLayout;
    create_controls->addWidget(new QLabel(tr("Bee count:"), hivePage));
    create_controls->addWidget(bee_count);
    create_controls->addWidget(community_contribution);
    create_controls->addWidget(create_bct);
    hive_layout->addLayout(create_controls);
    QPushButton *refresh_hive = new QPushButton(tr("Refresh Hive status"), hivePage);
    refresh_hive->setObjectName(QStringLiteral("refreshHiveStatusButton"));
    hive_layout->addWidget(refresh_hive, 0, Qt::AlignHCenter);

    hive_layout->addStretch();

    transactionsPage = new QWidget(this);
    QVBoxLayout *vbox = new QVBoxLayout();
    QHBoxLayout *hbox_buttons = new QHBoxLayout();
    transactionView = new TransactionView(platformStyle, this);
    transactionView->setModel(walletModel);

    vbox->addWidget(transactionView);
    QPushButton *exportButton = new QPushButton(tr("&Export"), this);
    exportButton->setToolTip(tr("Export the data in the current tab to a file"));
    if (platformStyle->getImagesOnButtons()) {
        exportButton->setIcon(platformStyle->SingleColorIcon(":/icons/export"));
    }
    hbox_buttons->addStretch();
    hbox_buttons->addWidget(exportButton);
    vbox->addLayout(hbox_buttons);
    transactionsPage->setLayout(vbox);

    receiveCoinsPage = new ReceiveCoinsDialog(platformStyle);
    receiveCoinsPage->setModel(walletModel);

    sendCoinsPage = new SendCoinsDialog(platformStyle);
    sendCoinsPage->setModel(walletModel);

    usedSendingAddressesPage = new AddressBookPage(platformStyle, AddressBookPage::ForEditing, AddressBookPage::SendingTab, this);
    usedSendingAddressesPage->setModel(walletModel->getAddressTableModel());

    usedReceivingAddressesPage = new AddressBookPage(platformStyle, AddressBookPage::ForEditing, AddressBookPage::ReceivingTab, this);
    usedReceivingAddressesPage->setModel(walletModel->getAddressTableModel());

    addWidget(overviewPage);
    addWidget(transactionsPage);
    addWidget(receiveCoinsPage);
    addWidget(sendCoinsPage);
    addWidget(hivePage);

    connect(overviewPage, &OverviewPage::transactionClicked, this, &WalletView::transactionClicked);
    // Clicking on a transaction on the overview pre-selects the transaction on the transaction history page
    connect(overviewPage, &OverviewPage::transactionClicked, transactionView, qOverload<const QModelIndex&>(&TransactionView::focusTransaction));

    connect(overviewPage, &OverviewPage::outOfSyncWarningClicked, this, &WalletView::outOfSyncWarningClicked);
    connect(overviewPage, &OverviewPage::beeButtonClicked, this, &WalletView::gotoHivePage);

    connect(sendCoinsPage, &SendCoinsDialog::coinsSent, this, &WalletView::coinsSent);
    // Highlight transaction after send
    connect(sendCoinsPage, &SendCoinsDialog::coinsSent, transactionView, qOverload<const Txid&>(&TransactionView::focusTransaction));

    // Clicking on "Export" allows to export the transaction list
    connect(exportButton, &QPushButton::clicked, transactionView, &TransactionView::exportClicked);

    // Pass through messages from sendCoinsPage
    connect(sendCoinsPage, &SendCoinsDialog::message, this, &WalletView::message);
    // Pass through messages from transactionView
    connect(transactionView, &TransactionView::message, this, &WalletView::message);

    connect(this, &WalletView::setPrivacy, overviewPage, &OverviewPage::setPrivacy);
    connect(this, &WalletView::setPrivacy, this, &WalletView::disableTransactionView);

    // Pass through messages from wallet model
    connect(walletModel, &WalletModel::message, this, &WalletView::message);
    connect(create_bct, &QPushButton::clicked, this, [this, bee_count, community_contribution, hive_status, refresh_hive] {
        const auto confirmation{QMessageBox::question(
            this, tr("Create Maza Hive BCT"),
            tr("Create a Hive BCT for %1 bees, %2 community contribution? The wallet will construct and fund the Maza transaction plus network fee.")
                .arg(bee_count->value()).arg(community_contribution->isChecked() ? tr("with") : tr("without")),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel)};
        if (confirmation != QMessageBox::Yes) return;
        if (walletModel->getEncryptionStatus() == WalletModel::Locked) {
            unlockWallet();
            if (walletModel->getEncryptionStatus() == WalletModel::Locked) return;
        }
        const auto created{walletModel->wallet().createHiveBct(bee_count->value(),
                                                                community_contribution->isChecked(),
                                                                std::nullopt, std::nullopt)};
        if (!created) {
            hive_status->setText(QString::fromStdString(util::ErrorString(created).original));
            return;
        }
        hive_status->setText(tr("Created wallet-owned Maza Hive BCT %1.").arg(QString::fromStdString((*created)->GetHash().GetHex())));
        refresh_hive->click();
    });
    connect(refresh_hive, &QPushButton::clicked, this, [this, hive_status, beekeeper_enabled] {
        if (!walletModel->wallet().wallet()) {
            hive_status->setText(tr("Wallet Hive status is unavailable."));
            return;
        }
        // Refresh can follow wallet RPC or another UI action that toggled
        // BeeKeeper; keep the control synchronized without retriggering the
        // wallet setter from its toggled signal.
        const QSignalBlocker blocker{beekeeper_enabled};
        beekeeper_enabled->setChecked(walletModel->wallet().isBeeKeeperEnabled());
        beekeeper_enabled->setEnabled(walletModel->getEncryptionStatus() != WalletModel::Locked);
        const auto& consensus{Params().GetConsensus()};
        if (!consensus.maza.enabled) {
            hive_status->setText(tr("Maza Hive status is unavailable on this chain."));
            return;
        }
        const auto& hive{consensus.maza.hive_gate};
        const auto transactions{walletModel->wallet().getWalletTxs()};
        const int maturity{hive.bee_gestation_blocks};
        const CScript creation{hive.bee_creation_script.begin(), hive.bee_creation_script.end()};
        maza::qt::HiveWalletStatus summary;
        for (const auto& wallet_tx : transactions) {
            if (!maza::qt::IsWalletBct(wallet_tx, creation)) continue;
            interfaces::WalletTxStatus status{};
            int blocks{0};
            int64_t block_time{0};
            if (!walletModel->wallet().tryGetTxStatus(wallet_tx.tx->GetHash(), status, blocks, block_time)) {
                // Keep an unconfirmed or temporarily unavailable wallet BCT in
                // the total; zero depth is not mature and does not fabricate
                // confirmations.
                maza::qt::AddWalletBct(summary, 0, maturity, hive.bee_lifespan_blocks);
                continue;
            }
            maza::qt::AddWalletBct(summary, status.depth_in_main_chain, maturity, hive.bee_lifespan_blocks);
        }
        const auto keeper_state{maza::qt::BeeKeeperAvailability(
            walletModel->getEncryptionStatus() == WalletModel::Locked,
            walletModel->wallet().isBeeKeeperEnabled())};
        hive_status->setText(tr("BeeKeeper: %1.\nWallet Hive BCTs: %2 total, %3 immature, %4 mature, %5 expired. Maturity threshold: %6 confirmations (mature above threshold).\n")
            .arg(QString::fromUtf8(keeper_state.data(), static_cast<qsizetype>(keeper_state.size())))
            .arg(summary.total).arg(summary.immature).arg(summary.mature).arg(summary.expired).arg(maturity));
    });


    // Handle changes in encryption status
    connect(beekeeper_enabled, &QCheckBox::toggled, this, [this](bool enabled) {
        walletModel->wallet().setBeeKeeperEnabled(enabled);
    });
    connect(walletModel, &WalletModel::encryptionStatusChanged, this, [this, beekeeper_enabled] {
        if (currentWidget() != hivePage) return;
        // Wallet lock/unlock changes BeeKeeper availability; refresh the
        // displayed wallet-owned setting without invoking the setter again.
        const QSignalBlocker blocker{beekeeper_enabled};
        beekeeper_enabled->setChecked(walletModel->wallet().isBeeKeeperEnabled());
        beekeeper_enabled->setEnabled(walletModel->getEncryptionStatus() != WalletModel::Locked);
    });
    connect(walletModel, &WalletModel::encryptionStatusChanged, this, &WalletView::encryptionStatusChanged);
    connect(walletModel, &WalletModel::encryptionStatusChanged, this, [this] {
        if (currentWidget() != hivePage) return;
        if (const auto refresh = hivePage->findChild<QPushButton*>(QStringLiteral("refreshHiveStatusButton"))) refresh->click();
    });

    // Balloon pop-up for new transaction
    auto* transaction_model = walletModel->getTransactionTableModel();
    connect(transaction_model, &TransactionTableModel::rowsInserted, this, &WalletView::processNewTransaction);
    const auto refresh_hive_status = hivePage->findChild<QPushButton*>(QStringLiteral("refreshHiveStatusButton"));
    if (refresh_hive_status) {
        connect(transaction_model, &TransactionTableModel::rowsInserted, this,
                [this, refresh_hive_status](const QModelIndex&, int, int) {
                    if (currentWidget() == hivePage) refresh_hive_status->click();
                });
        connect(this, &QStackedWidget::currentChanged, this,
                [this, refresh_hive_status](int index) {
                    if (widget(index) == hivePage) refresh_hive_status->click();
                });
    }

    // Ask for passphrase if needed
    connect(walletModel, &WalletModel::requireUnlock, this, &WalletView::unlockWallet);

    // Show progress dialog
    connect(walletModel, &WalletModel::showProgress, this, &WalletView::showProgress);
}

WalletView::~WalletView() = default;

void WalletView::setClientModel(ClientModel *_clientModel)
{
    QObject::disconnect(hiveTipConnection);
    this->clientModel = _clientModel;

    overviewPage->setClientModel(_clientModel);
    sendCoinsPage->setClientModel(_clientModel);
    walletModel->setClientModel(_clientModel);
    if (_clientModel) {
        const auto refresh = hivePage->findChild<QPushButton*>(QStringLiteral("refreshHiveStatusButton"));
        if (refresh) {
            hiveTipConnection = connect(_clientModel, &ClientModel::numBlocksChanged, this,
                    [this, refresh](int, const QDateTime&, double, SyncType, SynchronizationState) {
                        if (currentWidget() == hivePage) refresh->click();
                    });
        }
    }
}

void WalletView::processNewTransaction(const QModelIndex& parent, int start, int /*end*/)
{
    // Prevent balloon-spam when initial block download is in progress
    if (!clientModel || clientModel->node().isInitialBlockDownload()) {
        return;
    }

    TransactionTableModel *ttm = walletModel->getTransactionTableModel();
    if (!ttm || ttm->processingQueuedTransactions())
        return;

    QString date = ttm->index(start, TransactionTableModel::Date, parent).data().toString();
    qint64 amount = ttm->index(start, TransactionTableModel::Amount, parent).data(Qt::EditRole).toLongLong();
    QString type = ttm->index(start, TransactionTableModel::Type, parent).data().toString();
    QModelIndex index = ttm->index(start, 0, parent);
    QString address = ttm->data(index, TransactionTableModel::AddressRole).toString();
    QString label = GUIUtil::HtmlEscape(ttm->data(index, TransactionTableModel::LabelRole).toString());

    Q_EMIT incomingTransaction(date, walletModel->getOptionsModel()->getDisplayUnit(), amount, type, address, label, GUIUtil::HtmlEscape(walletModel->getWalletName()));
}

void WalletView::gotoOverviewPage()
{
    setCurrentWidget(overviewPage);
}

void WalletView::gotoHistoryPage()
{
    setCurrentWidget(transactionsPage);
}

void WalletView::gotoReceiveCoinsPage()
{
    setCurrentWidget(receiveCoinsPage);
}

void WalletView::gotoSendCoinsPage(QString addr)
{
    setCurrentWidget(sendCoinsPage);

    if (!addr.isEmpty())
        sendCoinsPage->setAddress(addr);
}

void WalletView::gotoHivePage()
{
    setCurrentWidget(hivePage);
}

void WalletView::gotoSignMessageTab(QString addr)
{
    // calls show() in showTab_SM()
    SignVerifyMessageDialog *signVerifyMessageDialog = new SignVerifyMessageDialog(platformStyle, this);
    signVerifyMessageDialog->setAttribute(Qt::WA_DeleteOnClose);
    signVerifyMessageDialog->setModel(walletModel);
    signVerifyMessageDialog->showTab_SM(true);

    if (!addr.isEmpty())
        signVerifyMessageDialog->setAddress_SM(addr);
}

void WalletView::gotoVerifyMessageTab(QString addr)
{
    // calls show() in showTab_VM()
    SignVerifyMessageDialog *signVerifyMessageDialog = new SignVerifyMessageDialog(platformStyle, this);
    signVerifyMessageDialog->setAttribute(Qt::WA_DeleteOnClose);
    signVerifyMessageDialog->setModel(walletModel);
    signVerifyMessageDialog->showTab_VM(true);

    if (!addr.isEmpty())
        signVerifyMessageDialog->setAddress_VM(addr);
}

bool WalletView::handlePaymentRequest(const SendCoinsRecipient& recipient)
{
    return sendCoinsPage->handlePaymentRequest(recipient);
}

void WalletView::showOutOfSyncWarning(bool fShow)
{
    overviewPage->showOutOfSyncWarning(fShow);
}

void WalletView::encryptWallet()
{
    auto dlg = new AskPassphraseDialog(AskPassphraseDialog::Encrypt, this);
    dlg->setModel(walletModel);
    connect(dlg, &QDialog::finished, this, &WalletView::encryptionStatusChanged);
    GUIUtil::ShowModalDialogAsynchronously(dlg);
}

void WalletView::backupWallet()
{
    QString filename = GUIUtil::getSaveFileName(this,
        tr("Backup Wallet"), QString(),
        //: Name of the wallet data file format.
        tr("Wallet Data") + QLatin1String(" (*.dat)"), nullptr);

    if (filename.isEmpty())
        return;

    if (!walletModel->wallet().backupWallet(filename.toLocal8Bit().data())) {
        Q_EMIT message(tr("Backup Failed"), tr("There was an error trying to save the wallet data to %1.").arg(filename),
            CClientUIInterface::MSG_ERROR);
        }
    else {
        Q_EMIT message(tr("Backup Successful"), tr("The wallet data was successfully saved to %1.").arg(filename),
            CClientUIInterface::MSG_INFORMATION);
    }
}

void WalletView::changePassphrase()
{
    auto dlg = new AskPassphraseDialog(AskPassphraseDialog::ChangePass, this);
    dlg->setModel(walletModel);
    GUIUtil::ShowModalDialogAsynchronously(dlg);
}

void WalletView::unlockWallet()
{
    // Unlock wallet when requested by wallet model
    if (walletModel->getEncryptionStatus() == WalletModel::Locked) {
        AskPassphraseDialog dlg(AskPassphraseDialog::Unlock, this);
        dlg.setModel(walletModel);
        // A modal dialog must be synchronous here as expected
        // in the WalletModel::requestUnlock() function.
        dlg.exec();
    }
}

void WalletView::usedSendingAddresses()
{
    GUIUtil::bringToFront(usedSendingAddressesPage);
}

void WalletView::usedReceivingAddresses()
{
    GUIUtil::bringToFront(usedReceivingAddressesPage);
}

void WalletView::showProgress(const QString &title, int nProgress)
{
    if (nProgress == 0) {
        progressDialog = new QProgressDialog(title, tr("Cancel"), 0, 100);
        GUIUtil::PolishProgressDialog(progressDialog);
        progressDialog->setWindowModality(Qt::ApplicationModal);
        progressDialog->setAutoClose(false);
        progressDialog->setValue(0);
    } else if (nProgress == 100) {
        if (progressDialog) {
            progressDialog->close();
            progressDialog->deleteLater();
            progressDialog = nullptr;
        }
    } else if (progressDialog) {
        if (progressDialog->wasCanceled()) {
            getWalletModel()->wallet().abortRescan();
        } else {
            progressDialog->setValue(nProgress);
        }
    }
}

void WalletView::disableTransactionView(bool disable)
{
    transactionView->setDisabled(disable);
}
