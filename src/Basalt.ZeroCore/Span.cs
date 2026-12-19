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

        /// <summary>Initializes a new <see cref="Span{T}"/> over raw untyped unmanaged memory matching the BCL constructor signature.</summary>
        /// <param name="pointer">Untyped pointer to the first element.</param>
        /// <param name="length">Number of elements in the span.</param>
        public Span(void* pointer, int length)
        {
            _pointer = (T*)pointer;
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

        /// <summary>Returns a bounds-checked sub-span beginning at <paramref name="start"/>.</summary>
        /// <param name="start">Zero-based starting element index.</param>
        /// <returns>A slice from <paramref name="start"/> through the end of this span.</returns>
        public Span<T> Slice(int start)
        {
            if ((uint)start > (uint)_length)
            {
                Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowIndexOutOfRangeException();
            }
            return new Span<T>(_pointer + start, _length - start);
        }

        /// <summary>Returns a bounds-checked sub-span beginning at <paramref name="start"/> with <paramref name="length"/> elements.</summary>
        /// <param name="start">Zero-based starting element index.</param>
        /// <param name="length">Number of elements in the resulting slice.</param>
        /// <returns>The requested slice.</returns>
        public Span<T> Slice(int start, int length)
        {
            if ((ulong)(uint)start + (ulong)(uint)length > (ulong)(uint)_length)
            {
                Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowIndexOutOfRangeException();
            }
            return new Span<T>(_pointer + start, length);
        }

        /// <summary>Zero-fills every byte backing this span.</summary>
        public void Clear()
        {
            if (_length <= 0)
            {
                return;
            }
            byte* dst = (byte*)_pointer;
            nuint count = (nuint)_length * (nuint)sizeof(T);
            for (nuint i = 0; i < count; i++)
            {
                dst[i] = 0;
            }
        }

        /// <summary>Fills every element in this span with <paramref name="value"/>.</summary>
        /// <param name="value">Element value written to every slot.</param>
        public void Fill(T value)
        {
            for (int i = 0; i < _length; i++)
            {
                _pointer[i] = value;
            }
        }

        /// <summary>Copies all elements of this span into <paramref name="destination"/>.</summary>
        /// <param name="destination">Target span with length at least <see cref="Length"/>.</param>
        public void CopyTo(Span<T> destination)
        {
            if ((uint)_length > (uint)destination._length)
            {
                Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowIndexOutOfRangeException();
            }
            if (_length <= 0)
            {
                return;
            }
            Buffer.Memmove(
                ref *(byte*)destination._pointer,
                ref *(byte*)_pointer,
                (nuint)_length * (nuint)sizeof(T));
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

        /// <summary>Initializes a new <see cref="ReadOnlySpan{T}"/> over raw untyped unmanaged memory matching the BCL constructor signature.</summary>
        /// <param name="pointer">Untyped pointer to the first element.</param>
        /// <param name="length">Number of elements in the span.</param>
        public ReadOnlySpan(void* pointer, int length)
        {
            _pointer = (T*)pointer;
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

        /// <summary>Returns a bounds-checked read-only sub-span beginning at <paramref name="start"/>.</summary>
        /// <param name="start">Zero-based starting element index.</param>
        /// <returns>A read-only slice from <paramref name="start"/> through the end of this span.</returns>
        public ReadOnlySpan<T> Slice(int start)
        {
            if ((uint)start > (uint)_length)
            {
                Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowIndexOutOfRangeException();
            }
            return new ReadOnlySpan<T>(_pointer + start, _length - start);
        }

        /// <summary>Returns a bounds-checked read-only sub-span beginning at <paramref name="start"/> with <paramref name="length"/> elements.</summary>
        /// <param name="start">Zero-based starting element index.</param>
        /// <param name="length">Number of elements in the resulting slice.</param>
        /// <returns>The requested read-only slice.</returns>
        public ReadOnlySpan<T> Slice(int start, int length)
        {
            if ((ulong)(uint)start + (ulong)(uint)length > (ulong)(uint)_length)
            {
                Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowIndexOutOfRangeException();
            }
            return new ReadOnlySpan<T>(_pointer + start, length);
        }

        /// <summary>Copies all elements of this read-only span into <paramref name="destination"/>.</summary>
        /// <param name="destination">Target mutable span with length at least <see cref="Length"/>.</param>
        public void CopyTo(Span<T> destination)
        {
            if ((uint)_length > (uint)destination.Length)
            {
                Internal.Runtime.CompilerHelpers.ThrowHelpers.ThrowIndexOutOfRangeException();
            }
            for (int i = 0; i < _length; i++)
            {
                destination[i] = _pointer[i];
            }
        }
    }
}
