namespace System
{
    /// <summary>Represents a contiguous, bounds-tracked mutable memory view over unmanaged elements.</summary>
    /// <typeparam name="T">The unmanaged element type.</typeparam>
    public readonly unsafe ref struct Span<T> where T : unmanaged
    {
        /// <summary>Pointer to the first element of the span.</summary>
        private readonly T* _pointer;

        /// <summary>Number of elements accessible through the span.</summary>
        private readonly int _length;

        /// <summary>Initializes a new <see cref="Span{T}"/> over raw unmanaged memory.</summary>
        /// <param name="pointer">Pointer to the first element.</param>
        /// <param name="length">Number of elements in the span.</param>
        public Span(T* pointer, int length)
        {
            _pointer = pointer;
            _length = length;
        }

        /// <summary>Gets the number of elements in the span.</summary>
        public int Length => _length;

        /// <summary>Gets a bounds-checked mutable reference to the element at the specified zero-based index.</summary>
        /// <param name="index">Zero-based element index.</param>
        /// <returns>A reference to the indexed element.</returns>
        public ref T this[int index]
        {
            get
            {
                if ((uint)index >= (uint)_length)
                {
                    Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowIndexOutOfRangeException();
                }
                return ref _pointer[index];
            }
        }

        /// <summary>Zero-fills every byte backing this span.</summary>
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

    /// <summary>Represents a contiguous, read-only memory view over unmanaged elements.</summary>
    /// <typeparam name="T">The unmanaged element type.</typeparam>
    public readonly unsafe ref struct ReadOnlySpan<T> where T : unmanaged
    {
        /// <summary>Pointer to the first element of the read-only span.</summary>
        private readonly T* _pointer;

        /// <summary>Number of elements accessible through the read-only span.</summary>
        private readonly int _length;

        /// <summary>Initializes a new <see cref="ReadOnlySpan{T}"/> over raw unmanaged memory.</summary>
        /// <param name="pointer">Pointer to the first element.</param>
        /// <param name="length">Number of elements in the span.</param>
        public ReadOnlySpan(T* pointer, int length)
        {
            _pointer = pointer;
            _length = length;
        }

        /// <summary>Gets the number of elements in the span.</summary>
        public int Length => _length;

        /// <summary>Gets a bounds-checked read-only reference to the element at the specified zero-based index.</summary>
        /// <param name="index">Zero-based element index.</param>
        /// <returns>A read-only reference to the indexed element.</returns>
        public ref readonly T this[int index]
        {
            get
            {
                if ((uint)index >= (uint)_length)
                {
                    Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowIndexOutOfRangeException();
                }
                return ref _pointer[index];
            }
        }
    }
}
