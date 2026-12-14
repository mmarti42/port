/* Expose the snapshot functions to ctypes.CDLL(None) in isolated ABI tests. */
#include <Python.h>

int main(int argc, char **argv)
{
    return Py_BytesMain(argc, argv);
}
