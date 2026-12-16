using System;
using System.Diagnostics;
using System.Reflection;
using System.Threading;
using System.Windows.Forms;
using KeePass.Forms;
using KeePassLib.Keys;
using KeePassLib.Serialization;
using KeePassWinHello.Utilities;

namespace KeePassWinHello
{
    interface IKeyManager
    {
        int KeysCount { get; }

        void RevokeAll();
        void ClaimCurrentCacheType(AuthCacheType authCacheType);
    }

    class KeyManager : IKeyManager, IDisposable
    {
        private IKeyStorage _keyStorage;
        private readonly KeyCipher _keyCipher;
        private readonly UIContextManager _uiContextManager;

        private const int NoChanges = -777;
        private int _masterKeyTries = NoChanges;
        private IDisposable _warningSuppresser;

        private bool _notifiedAboutRdp = false;

        // Set when the plugin has filled in a stored key, cleared when KeePass reports the
        // database as opened. If KeePass shows the key prompt for the same database again
        // in the meantime, it has rejected the stored key (e.g. the master key was changed
        // on another device and synchronized).
        private static readonly TimeSpan PendingQuickUnlockTimeout = TimeSpan.FromMinutes(5);
        private readonly object _pendingLock = new object();
        private string _pendingQuickUnlockPath;
        private DateTime _pendingQuickUnlockSince;

        public int KeysCount { get { return _keyStorage.Count; } }

        public KeyManager(UIContextManager uiContextManager, KeyCipher keyCipher)
        {
            _uiContextManager = uiContextManager;
            _keyCipher = keyCipher;
            _keyStorage = KeyStorageFactory.Create(_keyCipher.AuthProvider);
        }

        public void OnKeyPrompt(KeyPromptForm keyPromptForm)
        {
            if (!Settings.Instance.Enabled)
                return;

            string dbPath = GetDbPath(keyPromptForm);
            if (!Settings.Instance.IsDatabaseEnabled(dbPath))
                return;

            if (SystemInformation.TerminalServerSession) // RDP
            {
                if (!_notifiedAboutRdp)
                {
                    MessageBox.Show(_uiContextManager.CurrentContext,
                        "Windows Hello is not available for a remote session. Unfortunately, you are forced to enter database using default authorization.\n" +
                        "The key will be kept in case you prompt to enter without using RDP. The usual key retention settings are being applied.",
                        Settings.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    _notifiedAboutRdp = true;
                }
                return;
            }
            else
            {
                _notifiedAboutRdp = false;
            }

            if (WasStoredKeyRejected(dbPath))
            {
                DropRejectedStoredKey(keyPromptForm, dbPath);
                return; // let the user enter the master key in this prompt
            }

            if (keyPromptForm.SecureDesktopMode)
            {
                if (IsKeyForDataBaseExist(dbPath))
                    RestartPromptOnMainDesktopAndSuppressWarning(keyPromptForm);
            }
            else
            {
                StopMonitorWarning();
                bool restartedFromSecureDesktop = RestoreSecureDesktopSettings();
                Unlock(keyPromptForm, dbPath, restartedFromSecureDesktop);
            }
        }

        private void RestartPromptOnMainDesktopAndSuppressWarning(KeyPromptForm keyPromptForm)
        {
            IDisposable warningSuppresser = null;
            if (Interlocked.CompareExchange(ref _warningSuppresser, null, null) == null) // Volatile.Read is unavailable in net4.0
                warningSuppresser = KeePassWarningSuppresser.SuppressAllWarningWindows(_uiContextManager);

            try
            {
                RestartPromptOnMainDesktop(keyPromptForm);

                //continue supression until the next prompt appears
                if (Interlocked.CompareExchange(ref _warningSuppresser, warningSuppresser, null) == null)
                    warningSuppresser = null;
            }
            finally
            {
                if (warningSuppresser != null)
                    warningSuppresser.Dispose();
            }
        }

        private void RestartPromptOnMainDesktop(KeyPromptForm keyPromptForm)
        {
            int masterKeyTries = KeePass.Program.Config.Security.MasterKeyTries;
            Interlocked.Exchange(ref _masterKeyTries, masterKeyTries);
            KeePass.Program.Config.Security.MasterKeyTries = ++masterKeyTries;
            KeePass.Program.Config.Security.MasterKeyOnSecureDesktop = false;

            SetCompositeKey(keyPromptForm, new CompositeKey());
            CloseFormWithResult(keyPromptForm, DialogResult.OK);
        }

        private bool RestoreSecureDesktopSettings()
        {
            int oldTriesValue = Interlocked.Exchange(ref _masterKeyTries, NoChanges);
            if (oldTriesValue != NoChanges)
            {
                KeePass.Program.Config.Security.MasterKeyTries = oldTriesValue;
                KeePass.Program.Config.Security.MasterKeyOnSecureDesktop = true;
                return true;
            }

            return false;
        }

        public void OnDBClosing(object sender, FileClosingEventArgs e)
        {
            if (e == null)
            {
                Debug.Fail("Event is null");
                return;
            }

            if (SystemInformation.TerminalServerSession) // RDP
                return;

            if (e.Cancel || e.Database == null || e.Database.IOConnectionInfo == null)
                return;

            var databaseMasterKey = e.Database.MasterKey;
            if (databaseMasterKey == null)
                return;

            string dbPath = e.Database.IOConnectionInfo.Path;
            if (!Settings.Instance.IsDatabaseEnabled(dbPath))
                return;

            Lock(IsDBLocking(e), dbPath, databaseMasterKey);
        }

        private void StopMonitorWarning()
        {
            using (_warningSuppresser)
                _warningSuppresser = null;
        }

        private void Unlock(KeyPromptForm keyPromptForm, string dbPath, bool restartedFromSecureDesktop)
        {
            try
            {
                CompositeKey compositeKey;
                if (ExtractCompositeKey(dbPath, keyPromptForm, out compositeKey))
                {
                    MarkQuickUnlockPending(dbPath);
                    // The Windows Hello dialog had the foreground. Take it back, so that whatever
                    // KeePass shows next (the database, or an "invalid key" error followed by a
                    // new key prompt) is not opened behind other windows.
                    if (KeePass.Program.MainForm != null)
                        BringToFrontSafe(KeePass.Program.MainForm);
                    SetCompositeKey(keyPromptForm, compositeKey);
                    CloseFormWithResult(keyPromptForm, DialogResult.OK);
                }
            }
            catch (AuthProviderKeyNotFoundException ex)
            {
                // It's expected not to throw exceptions
                ClaimCurrentCacheType(AuthCacheType.Local);
                _uiContextManager.CurrentContext.ShowError(ex, "Credential Manager storage has been turned off. Use Options dialog to turn it on.");
                CloseFormWithResult(keyPromptForm, DialogResult.Cancel);
            }
            catch (AuthProviderUserCancelledException)
            {
                CloseFormWithResult(keyPromptForm, DialogResult.Cancel);
            }
            catch (AuthProviderInvalidTicketException ex)
            {
                _uiContextManager.CurrentContext.ShowError(ex);
                if (restartedFromSecureDesktop)
                    CloseFormWithResult(keyPromptForm, DialogResult.Cancel);
            }
            catch (StoredKeyUnreadableException)
            {
                BringToFrontSafe(keyPromptForm);
                keyPromptForm.Shown += OnRejectedKeyPromptShown;
                MessageBox.Show(_uiContextManager.CurrentContext,
                    "The stored key for this database could not be decrypted, so it has been removed. " +
                    "This happens when the Windows Hello key was recreated, e.g. by another KeePass instance " +
                    "with different KeePassWinHello settings.\n\n" +
                    "Please enter the master key. Windows Hello will be used again after the next lock.",
                    Settings.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
        }

        private void Lock(bool isDbLocking, string dbPath, CompositeKey databaseMasterKey)
        {
            try
            {
                if (!isDbLocking && Settings.Instance.GetAuthCacheType() == AuthCacheType.Local)
                {
                    _keyStorage.Remove(dbPath);
                }
                else if (Settings.Instance.Enabled)
                {
                    _keyStorage.AddOrUpdate(dbPath, ProtectedKey.Create(databaseMasterKey, _keyCipher));
                }
            }
            catch (AuthProviderKeyNotFoundException ex)
            {
                // It's expected not to throw exceptions
                ClaimCurrentCacheType(AuthCacheType.Local);
                _uiContextManager.CurrentContext.ShowError(ex, "Credential Manager storage has been turned off. Use Options dialog to turn it on.");
            }
            catch (AuthProviderInvalidKeyException ex)
            {
                // It's expected not to throw exceptions
                ClaimCurrentCacheType(AuthCacheType.Local);
                _uiContextManager.CurrentContext.ShowError(ex,
                    "For security reasons Credential Manager storage has been turned off. Use Options dialog to turn it on.");
            }
            catch (AuthProviderUserCancelledException)
            {
                // it's OK
            }
        }

        public void OnDBOpened(string dbPath)
        {
            lock (_pendingLock)
            {
                if (_pendingQuickUnlockPath == dbPath)
                    _pendingQuickUnlockPath = null;
            }
        }

        private void MarkQuickUnlockPending(string dbPath)
        {
            lock (_pendingLock)
            {
                _pendingQuickUnlockPath = dbPath;
                _pendingQuickUnlockSince = DateTime.UtcNow;
            }
        }

        private bool WasStoredKeyRejected(string dbPath)
        {
            lock (_pendingLock)
            {
                bool rejected = !String.IsNullOrEmpty(dbPath)
                    && _pendingQuickUnlockPath == dbPath
                    && DateTime.UtcNow - _pendingQuickUnlockSince < PendingQuickUnlockTimeout;
                _pendingQuickUnlockPath = null;
                return rejected;
            }
        }

        private void DropRejectedStoredKey(KeyPromptForm keyPromptForm, string dbPath)
        {
            StopMonitorWarning();
            RestoreSecureDesktopSettings();
            try
            {
                _keyStorage.Remove(dbPath);
            }
            catch (Exception ex)
            {
                Debug.Fail(ex.Message);
            }

            // The Windows Hello dialog of the rejected attempt had the foreground; without
            // this the notice and the following key prompt open behind other windows.
            BringToFrontSafe(keyPromptForm);
            keyPromptForm.Shown += OnRejectedKeyPromptShown;

            MessageBox.Show(_uiContextManager.CurrentContext,
                "KeePass did not accept the stored key for this database, so it has been removed. " +
                "This happens when the master key was changed, e.g. on another device.\n\n" +
                "Please enter the master key. Windows Hello will be used again after the next lock.",
                Settings.ProductName, MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        private static void OnRejectedKeyPromptShown(object sender, EventArgs e)
        {
            var form = sender as Form;
            if (form == null)
                return;
            form.Shown -= OnRejectedKeyPromptShown;
            BringToFrontSafe(form);
        }

        // Deliberately not Win32Window.EnsureForeground(): that also sends a "restore"
        // message, which is not wanted for the key prompt.
        private static void BringToFrontSafe(Form form)
        {
            try
            {
                const byte VK_MENU = 0x12;
                const uint KEYEVENTF_KEYUP = 0x2;
                // A single ALT press lifts the foreground lock that the Hello dialog left behind
                keybd_event(VK_MENU, 0, 0, UIntPtr.Zero);
                keybd_event(VK_MENU, 0, KEYEVENTF_KEYUP, UIntPtr.Zero);
                SetForegroundWindow(form.Handle);
                form.Activate();
            }
            catch (Exception ex)
            {
                Debug.Fail(ex.Message);
            }
        }

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        private static extern void keybd_event(byte bVk, byte bScan, uint dwFlags, UIntPtr dwExtraInfo);

        [System.Runtime.InteropServices.DllImport("user32.dll")]
        [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
        private static extern bool SetForegroundWindow(IntPtr hWnd);

        public void RevokeAll()
        {
            _keyStorage.Clear();
        }

        public void ClaimCurrentCacheType(AuthCacheType authCacheType)
        {
            _keyCipher.AuthProvider.ClaimCurrentCacheType(authCacheType);
            _keyStorage.Clear();
            _keyStorage = KeyStorageFactory.Create(_keyCipher.AuthProvider);
            if (authCacheType == AuthCacheType.Local)
                Settings.Instance.WinStorageEnabled = false;
            // todo migrate
        }

        public void Dispose()
        {
            if (_warningSuppresser != null)
                _warningSuppresser.Dispose();
        }

        private static void CloseFormWithResult(KeyPromptForm keyPromptForm, DialogResult result)
        {
            // Remove flushing
            keyPromptForm.Visible = false;
            keyPromptForm.Opacity = 0;

            keyPromptForm.DialogResult = result;
            keyPromptForm.Close();
        }

        private bool IsKeyForDataBaseExist(string dbPath)
        {
            return !String.IsNullOrEmpty(dbPath)
                && _keyStorage.ContainsKey(dbPath);
        }

        private bool ExtractCompositeKey(string dbPath, IWin32Window keePassWindow, out CompositeKey compositeKey)
        {
            compositeKey = null;

            if (String.IsNullOrEmpty(dbPath))
                return false;

            ProtectedKey encryptedData;
            if (!_keyStorage.TryGetValue(dbPath, out encryptedData))
                return false;

            try
            {
                using (_uiContextManager.PushContext(Settings.DecryptConfirmationMessage, keePassWindow))
                {
                    compositeKey = encryptedData.GetCompositeKey(_keyCipher);
                    return true;
                }
            }
            catch (AuthProviderInvalidKeyException)
            {
                // The key might be compromised so we revoke all stored passwords
                ClaimCurrentCacheType(AuthCacheType.Local);
                throw;
            }
            catch (AuthProviderUserCancelledException)
            {
                if (Settings.Instance.RevokeOnCancel)
                    _keyStorage.Remove(dbPath);
                throw;
            }
            catch (AuthProviderInvalidTicketException)
            {
                throw;
            }
            catch (KeePassWinHelloException)
            {
                _keyStorage.Remove(dbPath);
                throw;
            }
            catch (Exception ex)
            {
                // Windows Hello unlocked fine, but the stored key cannot be decrypted with it.
                // This happens when the Windows Hello key was recreated after the key had been
                // stored (e.g. by another KeePass instance). The entry is useless now.
                _keyStorage.Remove(dbPath);
                throw new StoredKeyUnreadableException(ex);
            }
        }

        private sealed class StoredKeyUnreadableException : Exception
        {
            public StoredKeyUnreadableException(Exception inner)
                : base("The stored key could not be decrypted.", inner) { }
        }

        private static void SetCompositeKey(KeyPromptForm keyPromptForm, CompositeKey compositeKey)
        {
            var fieldInfo = keyPromptForm.GetType().GetField("m_pKey", BindingFlags.Instance | BindingFlags.NonPublic);
            if (fieldInfo != null)
                fieldInfo.SetValue(keyPromptForm, compositeKey);
        }

        private static bool IsDBLocking(FileClosingEventArgs e)
        {
            try
            {
                var FlagsProperty = typeof(FileClosingEventArgs).GetProperty("Flags");
                if (FlagsProperty == null)
                    return true;

                var FlagsType = FlagsProperty.PropertyType;
                int FlagsValue = Convert.ToInt32(FlagsProperty.GetValue(e, null));

                var names = Enum.GetNames(FlagsType);
                for (int i = 0; i != names.Length; ++i)
                {
                    if (names[i] == "Locking")
                    {
                        int Locking = Convert.ToInt32(Enum.GetValues(FlagsType).GetValue(i));
                        if ((FlagsValue & Locking) != Locking)
                        {
                            return false;
                        }
                        break;
                    }
                }
            }
            catch { }
            return true;
        }

        private static string GetDbPath(KeyPromptForm keyPromptForm)
        {
            var ioInfo = GetIoInfo(keyPromptForm);
            if (ioInfo == null)
                return null;
            return ioInfo.Path;
        }

        private static IOConnectionInfo GetIoInfo(KeyPromptForm keyPromptForm)
        {
            var fieldInfo = keyPromptForm.GetType().GetField("m_ioInfo", BindingFlags.Instance | BindingFlags.NonPublic);
            if (fieldInfo == null)
                return null;
            return fieldInfo.GetValue(keyPromptForm) as IOConnectionInfo;
        }
    }
}
