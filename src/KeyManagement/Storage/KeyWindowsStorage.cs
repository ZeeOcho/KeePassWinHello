using KeePassLib.Utility;
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;

namespace KeePassWinHello
{
    internal class KeyWindowsStorage : IKeyStorage
    {
        #region Credential Manager API
        private const int ERROR_NOT_FOUND = 0x490;

        private const int CRED_TYPE_GENERIC = 0x1;

        private const int CRED_PERSIST_LOCAL_MACHINE = 0x2;

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CREDENTIAL
        {
            public UInt32 Flags;
            public UInt32 Type;
            public IntPtr TargetName;
            public IntPtr Comment;
            public System.Runtime.InteropServices.ComTypes.FILETIME LastWritten;
            public UInt32 CredentialBlobSize;
            public IntPtr CredentialBlob;
            public UInt32 Persist;
            public UInt32 AttributeCount;
            public IntPtr Attributes;
            public IntPtr TargetAlias;
            public IntPtr UserName;

        }

        [DllImport("advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern BOOL CredDelete(string target, uint type, int reservedFlag);

        [DllImport("advapi32.dll", EntryPoint = "CredEnumerateW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern BOOL CredEnumerate(string target, uint flags, out uint count, out IntPtr credentialsPtr);

        [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern BOOL CredRead(string target, uint type, int reservedFlag, out IntPtr CredentialPtr);

        [DllImport("advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern BOOL CredWrite([In] ref CREDENTIAL userCredential, uint flags);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern BOOL CredFree([In] IntPtr cred);
        #endregion

        private const int _maxBlobSize = 512 * 5;
        private const string _credPrefix = Settings.ProductName + "_";

        public int Count
        {
            get
            {
                int count = 0;
                ForEach(ncred => count += IsExpired(ncred) ? 0 : 1);
                return count;
            }
        }

        public void Clear()
        {
            var credsToRemove = new List<string>();
            ForEach(ncred => credsToRemove.Add(Marshal.PtrToStringUni(ncred.TargetName)));

            foreach (var target in credsToRemove)
                CredDelete(target, CRED_TYPE_GENERIC, 0).ThrowOnError("CredDelete", ERROR_NOT_FOUND);
        }

        // The target name is visible to anyone who can list the user's credentials, so it
        // carries a hash of the database path instead of the path itself.
        private static string GetTarget(string path)
        {
            byte[] hash;
            using (var sha256 = SHA256.Create())
                hash = sha256.ComputeHash(Encoding.UTF8.GetBytes(path));
            return _credPrefix + "sha256-" + BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
        }

        // Up to v3.3.1 the plain database path was used. Such entries are still read, and
        // removed as soon as the key is stored again under the hashed name.
        private static string GetLegacyTarget(string path)
        {
            return _credPrefix + path;
        }

        private static bool CredentialExists(string target)
        {
            IntPtr ncredPtr;
            if (!CredRead(target, CRED_TYPE_GENERIC, 0, out ncredPtr).Result)
                return false;
            CredFree(ncredPtr);
            return true;
        }

        private static string ResolveTarget(string dbPath)
        {
            string target = GetTarget(dbPath);
            if (CredentialExists(target))
                return target;

            string legacyTarget = GetLegacyTarget(dbPath);
            return CredentialExists(legacyTarget) ? legacyTarget : target;
        }

        public void AddOrUpdate(string dbPath, ProtectedKey protectedKey)
        {
            byte[] data = ProtectedKey.Serialize(protectedKey);
            try
            {
                if (data.Length > _maxBlobSize)
                    throw new ArgumentOutOfRangeException("protectedKey", "protectedKey blob has exceeded 2560 bytes");

                var ncred = new CREDENTIAL();
                try
                {
                    ncred.Type = CRED_TYPE_GENERIC;
                    ncred.Persist = CRED_PERSIST_LOCAL_MACHINE;
                    ncred.UserName = Marshal.StringToCoTaskMemUni(Settings.ProductName);
                    ncred.TargetName = Marshal.StringToCoTaskMemUni(GetTarget(dbPath));
                    ncred.CredentialBlob = Marshal.AllocCoTaskMem(data.Length);
                    Marshal.Copy(data, 0, ncred.CredentialBlob, data.Length);
                    ncred.CredentialBlobSize = (uint)data.Length;

                    CredWrite(ref ncred, 0).ThrowOnError("CredWrite");
                    CredDelete(GetLegacyTarget(dbPath), CRED_TYPE_GENERIC, 0); // migration, may not exist
                }
                finally
                {
                    Marshal.FreeCoTaskMem(ncred.UserName);
                    Marshal.FreeCoTaskMem(ncred.TargetName);
                    Marshal.FreeCoTaskMem(ncred.CredentialBlob);
                }
            }
            finally
            {
                MemUtil.ZeroByteArray(data);
            }
        }

        public bool ContainsKey(string dbPath)
        {
            IntPtr ncredPtr = IntPtr.Zero;
            try
            {
                bool hasKey = CredRead(ResolveTarget(dbPath), CRED_TYPE_GENERIC, 0, out ncredPtr).Result;
                return hasKey && !IsExpired((CREDENTIAL)Marshal.PtrToStructure(ncredPtr, typeof(CREDENTIAL)));
            }
            finally
            {
                if (ncredPtr != IntPtr.Zero)
                    CredFree(ncredPtr);
            }
        }

        public void Purge()
        {
            var credsToRemove = new List<string>();

            ForEach(ncred => {
                if (IsExpired(ncred))
                    credsToRemove.Add(Marshal.PtrToStringUni(ncred.TargetName));
            });

            foreach (var target in credsToRemove)
                CredDelete(target, CRED_TYPE_GENERIC, 0);
        }

        private bool IsExpired(CREDENTIAL ncred)
        {
            try
            {
                long highDateTime = (long)((uint)ncred.LastWritten.dwHighDateTime) << 32;
                long lowDateTime = (uint)ncred.LastWritten.dwLowDateTime;

                var createdDate = DateTime.FromFileTime(highDateTime | lowDateTime);
                if (DateTime.Now - createdDate >= Settings.Instance.InvalidatingTime)
                    return true;
            }
            catch (ArgumentOutOfRangeException)
            {
                return true;
            }

            return false;
        }

        private void ForEach(Action<CREDENTIAL> action)
        {
            IntPtr ncredsPtr;
            uint count;

            if (!CredEnumerate(_credPrefix + "*", 0, out count, out ncredsPtr)
                .ThrowOnError("CredEnumerate", ERROR_NOT_FOUND))
            {
                return;
            }

            try
            {
                for (int i = 0; i != count; ++i)
                {
                    IntPtr ncredPtr = Marshal.ReadIntPtr(ncredsPtr, i * IntPtr.Size);
                    var ncred = (CREDENTIAL)Marshal.PtrToStructure(ncredPtr, typeof(CREDENTIAL));

                    action(ncred);
                }
            }
            finally
            {
                CredFree(ncredsPtr);
            }
        }

        public void Remove(string dbPath)
        {
            CredDelete(GetLegacyTarget(dbPath), CRED_TYPE_GENERIC, 0); // may not exist
            CredDelete(GetTarget(dbPath), CRED_TYPE_GENERIC, 0).ThrowOnError("CredDelete", ERROR_NOT_FOUND);
        }

        public bool TryGetValue(string dbPath, out ProtectedKey protectedKey)
        {
            protectedKey = null;
            IntPtr ncredPtr;
            string target = ResolveTarget(dbPath);

            if (!CredRead(target, CRED_TYPE_GENERIC, 0, out ncredPtr).Result)
            {
                Debug.Assert(Marshal.GetLastWin32Error() == ERROR_NOT_FOUND);
                return false;
            }

            byte[] data = null;
            try
            {
                var ncred = (CREDENTIAL)Marshal.PtrToStructure(ncredPtr, typeof(CREDENTIAL));
                if (IsExpired(ncred))
                    return false;

                data = new byte[ncred.CredentialBlobSize];
                Marshal.Copy(ncred.CredentialBlob, data, 0, data.Length);

                protectedKey = ProtectedKey.Deserialize(data);
            }
            catch
            {
                CredDelete(target, CRED_TYPE_GENERIC, 0);
                throw;
            }
            finally
            {
                CredFree(ncredPtr);
                if (data != null)
                    MemUtil.ZeroByteArray(data);
            }
            return true;
        }
    }
}
