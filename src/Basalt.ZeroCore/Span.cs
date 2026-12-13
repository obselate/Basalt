namespace System
{
    public readonly unsafe ref struct Span<T> where T : unmanaged
    {
        private readonly T* _pointer;
        private readonly int _length;

        public Span(T* pointer, int length)
        {
            _pointer = pointer;
            _length = length;
        }

        public int Length => _length;

        public ref T this[int index] => ref _pointer[index];

        public void Clear()
        {
            byte* dst = (byte*)_pointer;
            nuint count = (nuint)_length * (nuint)sizeof(T);
            for (nuint i = 0; i < count; i++)
            {
                dst[i] = 0;
            }
        }
    }

    public readonly unsafe ref struct ReadOnlySpan<T> where T : unmanaged
    {
        private readonly T* _pointer;
        private readonly int _length;

        public ReadOnlySpan(T* pointer, int length)
        {
            _pointer = pointer;
            _length = length;
        }

        public int Length => _length;

        public ref readonly T this[int index] => ref _pointer[index];
    }
}
