#pragma once

#include "Pages.h"

#include <QMainWindow>
#include <QPointer>

class QLabel;
class QListWidget;
class QPushButton;
class QStackedWidget;
class QThread;

namespace dfir {

class EngineBase;
class ThemeSwitch;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(QWidget *parent = nullptr);
    ~MainWindow() override;

    // For tests / screenshots.
    WizardContext &context() { return m_ctx; }
    void setMode(AcquisitionMode mode);      // choose a mode and show its first step
    void showPage(int index);                // step of the current mode; -1 = start screen
    int currentPage() const { return m_index; }
    void startAcquisition();

protected:
    void closeEvent(QCloseEvent *event) override;

private slots:
    void next();
    void back();
    void onFinished(const dfir::AcquisitionResult &result);
    void newAcquisition();
    void toggleTheme();

private:
    enum FlowIndex { FSource, FDestination, FCase, FReview, FAcquire, FFinish };
    QWidget *buildSidebar();
    void showStart();
    void goTo(int index);
    void updateSteps();
    bool running() const { return m_thread != nullptr; }

    WizardContext m_ctx;
    QListWidget *m_steps = nullptr;
    QLabel *m_modeLabel = nullptr;
    ThemeSwitch *m_themeSwitch = nullptr;
    QStackedWidget *m_stack = nullptr;
    QWidget *m_titles = nullptr;
    QLabel *m_pageTitle = nullptr;
    QLabel *m_pageSubtitle = nullptr;
    QWidget *m_nav = nullptr;
    QPushButton *m_back = nullptr;
    QPushButton *m_next = nullptr;

    StartPage *m_start = nullptr;
    SourcePage *m_disk = nullptr;
    LogicalSourcePage *m_logical = nullptr;
    ArtifactSourcePage *m_artifacts = nullptr;
    DestinationPage *m_dest = nullptr;
    CasePage *m_case = nullptr;
    ReviewPage *m_review = nullptr;
    AcquirePage *m_acquire = nullptr;
    FinishPage *m_finish = nullptr;
    QVector<WizardPage *> m_flow;
    int m_index = -1;

    QThread *m_thread = nullptr;
    QPointer<EngineBase> m_engine;
    bool m_closeAfterCancel = false;
};

} // namespace dfir
