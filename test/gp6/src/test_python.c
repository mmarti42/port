/* Expose the snapshot functions to ctypes.CDLL(None) in isolated ABI tests. */
#include <Python.h>
#include <curl/curl.h>

int test_has_spnego(void)
{
    return (curl_version_info(CURLVERSION_NOW)->features & CURL_VERSION_SPNEGO) != 0;
}

int main(int argc, char **argv)
{
    return Py_BytesMain(argc, argv);
}
