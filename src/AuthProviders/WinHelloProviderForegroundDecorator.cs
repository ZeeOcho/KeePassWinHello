using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace KeePassWinHello
{
    class WinHelloProviderForegroundDecorator : IAuthProvider
    {
        private readonly IAuthProvider _winHelloProvider;
        private readonly UIContextManager _uiContextManager;

        public WinHelloProviderForegroundDecorator(IAuthProvider provider, UIContextManager uiContextManager)
        {
            if (provider == null)
                throw new ArgumentNullException("provider");

            _winHelloProvider = provider;
            _uiContextManager = uiContextManager;
        }

        public AuthCacheType CurrentCacheType
        {
            get
            {
                return _winHelloProvider.CurrentCacheType;
            }
        }

        public void ClaimCurrentCacheType(AuthCacheType newType)
        {
            _winHelloProvider.ClaimCurrentCacheType(newType);
        }

        public byte[] Encrypt(byte[] data)
        {
            return _winHelloProvider.Encrypt(data);
        }

        public byte[] PromptToDecrypt(byte[] data)
        {
            using (var tokenSource = new CancellationTokenSource())
            {
                var existingDialogs = Win32Window.FindAllCredentialDialogs();
                Task.Factory.StartNew(() => MakePromptWindowForegroundSafe(existingDialogs), tokenSource.Token);

                try
                {
                    var result = _winHelloProvider.PromptToDecrypt(data);
                    BringKeePassMainWindowToFrontSafe();
                    return result;
                }
                catch
                {
                    tokenSource.Cancel();
                    throw;
                } 
            }
        }

        private void BringKeePassMainWindowToFrontSafe()
        {
            try
            {
                var keePassWindowHandle = _uiContextManager.CurrentContext.ParentWindowHandle; //should not be null
                Win32Window.GetOrNull(keePassWindowHandle).EnsureForeground();
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.Fail(ex.Message);
            }
        }

        private static void MakePromptWindowForegroundSafe(ICollection<IntPtr> existingDialogs)
        {
            try
            {
                var win = Win32Window.FindNewCredentialDialog(existingDialogs, 2000);
                if (win != null)
                {
                    win.AllowOwnerSetForeground();
                    win.EnsureForeground();
                }
            }
            catch (Exception ex)
            {
                System.Diagnostics.Debug.Fail(ex.Message);
            }
        }
    }
}
