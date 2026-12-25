using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Reflection.Metadata;
using System.Reflection.PortableExecutable;
using System.Text;
using System.Xml.Linq;

namespace Basalt.Verify
{
    /// <summary>Audits 100% XML documentation coverage across all twenty-eight compiled Basalt assemblies via System.Reflection.Metadata.</summary>
    internal static class XmlDocCoverageAudit
    {
        /// <summary>Exact count of compiled assemblies audited for 100% XML documentation coverage.</summary>
        internal const int AuditedAssemblyCount = 28;

        /// <summary>Verifies every non-compiler-generated symbol across ZeroCore, x86_64 and ARM64 Kernel, SDK, Base, Verify SIPs, Tests, ImageBuilder, and Verify assemblies.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        internal static void VerifyAllAssemblies(string repoRoot)
        {
            (string dll, string xml)[] targets =
            [
                AssemblyPair(repoRoot, "src", "Basalt.ZeroCore"),
                AssemblyPair(repoRoot, "src", "Basalt.Kernel"),
                Arm64KernelPair(repoRoot),
                AssemblyPair(repoRoot, Path.Combine("user", "Sdk", "Runtime"), "Basalt.Sip.Runtime"),
                AssemblyPair(repoRoot, Path.Combine("user", "Sdk", "Interop"), "Basalt.Sip.Heap"),
                AssemblyPair(repoRoot, Path.Combine("user", "Sdk"), "Basalt.Sdk.Abi"),
                AssemblyPair(repoRoot, Path.Combine("user", "Sdk"), "Basalt.Sdk"),
                AssemblyPair(repoRoot, Path.Combine("user", "Base"), "Basalt.BaseInternal"),
                AssemblyPair(repoRoot, Path.Combine("user", "Base"), "Basalt.ConsoleCore"),
                AssemblyPair(repoRoot, Path.Combine("user", "Base"), "Basalt.Sip.Supervisor"),
                AssemblyPair(repoRoot, Path.Combine("user", "Base"), "Basalt.Sip.NvmeDriver"),
                AssemblyPair(repoRoot, Path.Combine("user", "Base"), "Basalt.Sip.AhciDriver"),
                AssemblyPair(repoRoot, Path.Combine("user", "Base"), "Basalt.Sip.Fs"),
                AssemblyPair(repoRoot, Path.Combine("user", "Base"), "Basalt.Sip.UsbInput"),
                AssemblyPair(repoRoot, Path.Combine("user", "Base"), "Basalt.Sip.Network"),
                AssemblyPair(repoRoot, Path.Combine("user", "Base"), "Basalt.Sip.Console"),
                AssemblyPair(repoRoot, Path.Combine("user", "Verify"), "Basalt.Verify.PicoTrapHost"),
                AssemblyPair(repoRoot, Path.Combine("user", "Verify"), "Basalt.Verify.PkgFixture"),
                AssemblyPair(repoRoot, Path.Combine("user", "Verify"), "Basalt.Sip.RingBench"),
                AssemblyPair(repoRoot, Path.Combine("user", "Verify"), "Basalt.Sip.AbiFuzzer"),
                AssemblyPair(repoRoot, Path.Combine("user", "Verify"), "Basalt.Sip.ChaosInspector"),
                AssemblyPair(repoRoot, Path.Combine("user", "Verify"), "Basalt.Sip.AbiClient"),
                AssemblyPair(repoRoot, Path.Combine("user", "Verify"), "Basalt.Sip.KernelChecks"),
                AssemblyPair(repoRoot, Path.Combine("user", "Verify"), "Basalt.Sip.SystemQualification"),
                AssemblyPair(repoRoot, "tests", "Basalt.Kernel.Tests"),
                AssemblyPair(repoRoot, "tools", "Basalt.ImageBuilder"),
                AssemblyPair(repoRoot, "tools", "Basalt.Sdk.Cli"),
                AssemblyPair(repoRoot, "tools", "Basalt.Verify")
            ];

            if (targets.Length != AuditedAssemblyCount)
            {
                throw new InvalidOperationException($"XmlDocCoverageAudit.AuditedAssemblyCount ({AuditedAssemblyCount}) does not match targets length ({targets.Length})");
            }

            int totalVerifiedMembers = 0;
            var errors = new List<string>();

            foreach ((string dllPath, string xmlPath) in targets)
            {
                if (!File.Exists(dllPath) || !File.Exists(xmlPath))
                {
                    throw new InvalidOperationException($"Missing assembly or XML doc file: {dllPath} / {xmlPath}");
                }
                totalVerifiedMembers += AuditAssemblyXmlDocs(dllPath, xmlPath, errors);
            }

            if (errors.Count > 0)
            {
                throw new InvalidOperationException($"XML documentation audit failed ({errors.Count} issues):\n" + string.Join("\n", errors.Take(25)));
            }

            Console.WriteLine($"[VERIFY] XML docs 100% coverage ok ({totalVerifiedMembers} metadata members verified across {targets.Length} assemblies)");
        }

        /// <summary>Builds the Release net11.0 DLL and XML path pair for a project.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <param name="category">Top-level folder (src, user, tests, or tools).</param>
        /// <param name="projectName">Project directory and assembly base name.</param>
        /// <returns>Tuple of compiled DLL path and XML documentation file path.</returns>
        private static (string dll, string xml) AssemblyPair(string repoRoot, string category, string projectName)
        {
            string binDir = Path.Combine(repoRoot, category, projectName, "bin", "Release", "net11.0");
            string binXml = Path.Combine(binDir, projectName + ".xml");
            if (File.Exists(binXml))
            {
                return (Path.Combine(binDir, projectName + ".dll"), binXml);
            }
            string objXml = Path.Combine(repoRoot, category, projectName, "obj", "Release", "net11.0", projectName + ".xml");
            return (Path.Combine(binDir, projectName + ".dll"), objXml);
        }

        /// <summary>Builds the Release net11.0 DLL and XML path pair for the ARM64 Ring-0 Basalt.Kernel assembly.</summary>
        /// <param name="repoRoot">Repository root directory.</param>
        /// <returns>Tuple of compiled ARM64 Basalt.Kernel.dll path and XML documentation file path.</returns>
        private static (string dll, string xml) Arm64KernelPair(string repoRoot)
        {
            string binDir = Path.Combine(repoRoot, "src", "Basalt.Kernel", "bin", "arm64", "Release", "net11.0");
            string binXml = Path.Combine(binDir, "Basalt.Kernel.xml");
            if (File.Exists(binXml))
            {
                return (Path.Combine(binDir, "Basalt.Kernel.dll"), binXml);
            }
            string objXml = Path.Combine(repoRoot, "src", "Basalt.Kernel", "obj", "arm64", "Release", "net11.0", "net11.0", "Basalt.Kernel.xml");
            return (Path.Combine(binDir, "Basalt.Kernel.dll"), objXml);
        }

        /// <summary>Audits every non-compiler-generated type, field, property, constructor, and method in one assembly.</summary>
        /// <param name="dllPath">Path to the compiled .dll assembly.</param>
        /// <param name="xmlPath">Path to the companion .xml documentation file.</param>
        /// <param name="errors">Error accumulator list.</param>
        /// <returns>Number of verified metadata symbols in the assembly.</returns>
        private static int AuditAssemblyXmlDocs(string dllPath, string xmlPath, List<string> errors)
        {
            XDocument doc = XDocument.Load(xmlPath);
            var members = new Dictionary<string, XElement>(StringComparer.Ordinal);
            foreach (XElement el in doc.Descendants("member"))
            {
                string? name = el.Attribute("name")?.Value;
                if (!string.IsNullOrEmpty(name))
                {
                    members[name] = el;
                }
            }

            var provider = new XmlDocSignatureProvider();
            int verifiedCount = 0;

            using var stream = File.OpenRead(dllPath);
            using var peReader = new PEReader(stream);
            MetadataReader reader = peReader.GetMetadataReader();

            foreach (TypeDefinitionHandle typeHandle in reader.TypeDefinitions)
            {
                TypeDefinition td = reader.GetTypeDefinition(typeHandle);
                string rawName = reader.GetString(td.Name);
                if (rawName == "<Module>" || rawName.StartsWith("<", StringComparison.Ordinal) || HasCompilerGeneratedAttribute(reader, td.GetCustomAttributes()))
                {
                    continue;
                }

                string fullTypeName = GetFullTypeName(reader, typeHandle);
                if (fullTypeName.Contains('<', StringComparison.Ordinal))
                {
                    continue;
                }
                string typeDocId = "T:" + fullTypeName;
                verifiedCount++;

                if (!members.TryGetValue(typeDocId, out XElement? typeEl))
                {
                    errors.Add($"{Path.GetFileName(dllPath)}: missing XML doc for {typeDocId}");
                }
                else
                {
                    ValidateSummary(dllPath, typeDocId, typeEl, errors);
                    foreach (GenericParameterHandle gpHandle in td.GetGenericParameters())
                    {
                        string gpName = reader.GetString(reader.GetGenericParameter(gpHandle).Name);
                        ValidateNamedChild(dllPath, typeDocId, typeEl, "typeparam", gpName, errors);
                    }
                }

                verifiedCount += AuditFields(reader, td, dllPath, fullTypeName, members, errors);
                HashSet<MethodDefinitionHandle> accessors = AuditProperties(reader, td, provider, dllPath, fullTypeName, members, errors, ref verifiedCount);
                verifiedCount += AuditMethods(reader, td, provider, accessors, dllPath, fullTypeName, members, errors);
            }

            return verifiedCount;
        }

        /// <summary>Audits XML documentation for all user-declared fields and enum values of a type.</summary>
        /// <param name="reader">Metadata reader.</param>
        /// <param name="td">Enclosing type definition.</param>
        /// <param name="dllPath">Assembly path for diagnostics.</param>
        /// <param name="fullTypeName">Full dotted enclosing type name.</param>
        /// <param name="members">Loaded XML member dictionary.</param>
        /// <param name="errors">Error accumulator list.</param>
        /// <returns>Count of verified fields.</returns>
        private static int AuditFields(
            MetadataReader reader,
            TypeDefinition td,
            string dllPath,
            string fullTypeName,
            Dictionary<string, XElement> members,
            List<string> errors)
        {
            int count = 0;
            bool isEnum = IsEnumType(reader, td);
            foreach (FieldDefinitionHandle fieldHandle in td.GetFields())
            {
                FieldDefinition fd = reader.GetFieldDefinition(fieldHandle);
                string fieldName = reader.GetString(fd.Name);
                if (fieldName.StartsWith("<", StringComparison.Ordinal) ||
                    (isEnum && fieldName == "value__") ||
                    HasCompilerGeneratedAttribute(reader, fd.GetCustomAttributes()))
                {
                    continue;
                }

                string fieldDocId = "F:" + fullTypeName + "." + fieldName;
                count++;
                if (!members.TryGetValue(fieldDocId, out XElement? fieldEl))
                {
                    errors.Add($"{Path.GetFileName(dllPath)}: missing XML doc for {fieldDocId}");
                }
                else
                {
                    ValidateSummary(dllPath, fieldDocId, fieldEl, errors);
                }
            }
            return count;
        }

        /// <summary>Audits XML documentation for all properties and indexers of a type and returns their accessor handles.</summary>
        /// <param name="reader">Metadata reader.</param>
        /// <param name="td">Enclosing type definition.</param>
        /// <param name="provider">Signature decoder.</param>
        /// <param name="dllPath">Assembly path for diagnostics.</param>
        /// <param name="fullTypeName">Full dotted enclosing type name.</param>
        /// <param name="members">Loaded XML member dictionary.</param>
        /// <param name="errors">Error accumulator list.</param>
        /// <param name="verifiedCount">Running verified member counter.</param>
        /// <returns>Set of getter and setter method handles owned by properties.</returns>
        private static HashSet<MethodDefinitionHandle> AuditProperties(
            MetadataReader reader,
            TypeDefinition td,
            XmlDocSignatureProvider provider,
            string dllPath,
            string fullTypeName,
            Dictionary<string, XElement> members,
            List<string> errors,
            ref int verifiedCount)
        {
            var accessors = new HashSet<MethodDefinitionHandle>();
            foreach (PropertyDefinitionHandle propHandle in td.GetProperties())
            {
                PropertyDefinition pd = reader.GetPropertyDefinition(propHandle);
                PropertyAccessors acc = pd.GetAccessors();
                if (!acc.Getter.IsNil) accessors.Add(acc.Getter);
                if (!acc.Setter.IsNil) accessors.Add(acc.Setter);

                if (HasCompilerGeneratedAttribute(reader, pd.GetCustomAttributes()))
                {
                    continue;
                }

                string propName = reader.GetString(pd.Name);
                MethodSignature<string> propSig = pd.DecodeSignature(provider, null);
                string propDocId = "P:" + fullTypeName + "." + propName;
                if (propSig.ParameterTypes.Length > 0)
                {
                    propDocId += "(" + string.Join(",", propSig.ParameterTypes) + ")";
                }

                verifiedCount++;
                if (!members.TryGetValue(propDocId, out XElement? propEl))
                {
                    errors.Add($"{Path.GetFileName(dllPath)}: missing XML doc for {propDocId}");
                }
                else
                {
                    ValidateSummary(dllPath, propDocId, propEl, errors);
                    if (propSig.ParameterTypes.Length > 0 && !acc.Getter.IsNil)
                    {
                        MethodDefinition getter = reader.GetMethodDefinition(acc.Getter);
                        foreach (ParameterHandle ph in getter.GetParameters())
                        {
                            Parameter p = reader.GetParameter(ph);
                            if (p.SequenceNumber > 0)
                            {
                                ValidateNamedChild(dllPath, propDocId, propEl, "param", reader.GetString(p.Name), errors);
                            }
                        }
                        ValidateReturns(dllPath, propDocId, propEl, errors);
                    }
                }
            }
            return accessors;
        }

        /// <summary>Audits XML documentation for all constructors and non-accessor methods of a type.</summary>
        /// <param name="reader">Metadata reader.</param>
        /// <param name="td">Enclosing type definition.</param>
        /// <param name="provider">Signature decoder.</param>
        /// <param name="accessors">Property accessor handles to skip.</param>
        /// <param name="dllPath">Assembly path for diagnostics.</param>
        /// <param name="fullTypeName">Full dotted enclosing type name.</param>
        /// <param name="members">Loaded XML member dictionary.</param>
        /// <param name="errors">Error accumulator list.</param>
        /// <returns>Count of verified methods and constructors.</returns>
        private static int AuditMethods(
            MetadataReader reader,
            TypeDefinition td,
            XmlDocSignatureProvider provider,
            HashSet<MethodDefinitionHandle> accessors,
            string dllPath,
            string fullTypeName,
            Dictionary<string, XElement> members,
            List<string> errors)
        {
            int count = 0;
            bool isStaticClass = (td.Attributes & (TypeAttributes.Abstract | TypeAttributes.Sealed)) ==
                (TypeAttributes.Abstract | TypeAttributes.Sealed);
            foreach (MethodDefinitionHandle methodHandle in td.GetMethods())
            {
                if (accessors.Contains(methodHandle))
                {
                    continue;
                }
                MethodDefinition md = reader.GetMethodDefinition(methodHandle);
                string methodName = reader.GetString(md.Name);
                if (methodName == ".cctor" ||
                    (isStaticClass && methodName == ".ctor") ||
                    methodName.StartsWith("<", StringComparison.Ordinal) ||
                    HasCompilerGeneratedAttribute(reader, md.GetCustomAttributes()))
                {
                    continue;
                }

                string xmlMethodName = methodName == ".ctor" ? "#ctor" : methodName;
                MethodSignature<string> sig = md.DecodeSignature(provider, null);
                int genericArity = md.GetGenericParameters().Count;

                var idBuilder = new StringBuilder();
                idBuilder.Append("M:").Append(fullTypeName).Append('.').Append(xmlMethodName);
                if (genericArity > 0)
                {
                    idBuilder.Append("``").Append(genericArity.ToString(CultureInfo.InvariantCulture));
                }
                if (sig.ParameterTypes.Length > 0)
                {
                    idBuilder.Append('(').Append(string.Join(",", sig.ParameterTypes)).Append(')');
                }
                string methodDocId = idBuilder.ToString();
                count++;

                if (!members.TryGetValue(methodDocId, out XElement? methodEl))
                {
                    errors.Add($"{Path.GetFileName(dllPath)}: missing XML doc for {methodDocId}");
                    continue;
                }

                ValidateSummary(dllPath, methodDocId, methodEl, errors);
                foreach (GenericParameterHandle gpHandle in md.GetGenericParameters())
                {
                    string gpName = reader.GetString(reader.GetGenericParameter(gpHandle).Name);
                    ValidateNamedChild(dllPath, methodDocId, methodEl, "typeparam", gpName, errors);
                }
                foreach (ParameterHandle paramHandle in md.GetParameters())
                {
                    Parameter p = reader.GetParameter(paramHandle);
                    if (p.SequenceNumber == 0)
                    {
                        continue;
                    }
                    string paramName = reader.GetString(p.Name);
                    if (!string.IsNullOrEmpty(paramName))
                    {
                        ValidateNamedChild(dllPath, methodDocId, methodEl, "param", paramName, errors);
                    }
                }
                if (methodName != ".ctor" && sig.ReturnType != "System.Void")
                {
                    ValidateReturns(dllPath, methodDocId, methodEl, errors);
                }
            }
            return count;
        }

        /// <summary>Computes the Roslyn XML doc full dotted type name for a type definition handle.</summary>
        /// <param name="reader">Metadata reader owning the type.</param>
        /// <param name="handle">Type definition handle.</param>
        /// <returns>The full dotted type name including enclosing types.</returns>
        internal static string GetFullTypeName(MetadataReader reader, TypeDefinitionHandle handle)
        {
            return GetFullTypeName(reader, handle, new HashSet<EntityHandle>());
        }

        /// <summary>Computes the Roslyn XML doc full dotted type name while guarding against cyclic declaring-type metadata.</summary>
        /// <param name="reader">Metadata reader owning the type.</param>
        /// <param name="handle">Type definition handle.</param>
        /// <param name="visited">Active recursion set of visited metadata handles.</param>
        /// <returns>The full dotted type name including enclosing types.</returns>
        private static string GetFullTypeName(MetadataReader reader, TypeDefinitionHandle handle, HashSet<EntityHandle> visited)
        {
            if (!visited.Add(handle))
            {
                throw new BadImageFormatException("Cyclic nested TypeDefinition metadata detected");
            }
            try
            {
                TypeDefinition td = reader.GetTypeDefinition(handle);
                string name = reader.GetString(td.Name);
                if (td.IsNested)
                {
                    TypeDefinitionHandle declaring = td.GetDeclaringType();
                    if (declaring.IsNil)
                    {
                        throw new BadImageFormatException("Nested TypeDefinition missing declaring type handle");
                    }
                    return GetFullTypeName(reader, declaring, visited) + "." + name;
                }
                string ns = reader.GetString(td.Namespace);
                return string.IsNullOrEmpty(ns) ? name : ns + "." + name;
            }
            finally
            {
                visited.Remove(handle);
            }
        }

        /// <summary>Determines whether a type definition derives directly from System.Enum.</summary>
        /// <param name="reader">Metadata reader.</param>
        /// <param name="td">Type definition to inspect.</param>
        /// <returns>True when the type is an enumeration.</returns>
        private static bool IsEnumType(MetadataReader reader, TypeDefinition td)
        {
            if (td.BaseType.IsNil)
            {
                return false;
            }
            if (td.BaseType.Kind == HandleKind.TypeDefinition)
            {
                return GetFullTypeName(reader, (TypeDefinitionHandle)td.BaseType) == "System.Enum";
            }
            if (td.BaseType.Kind == HandleKind.TypeReference)
            {
                TypeReference tr = reader.GetTypeReference((TypeReferenceHandle)td.BaseType);
                return reader.GetString(tr.Namespace) == "System" && reader.GetString(tr.Name) == "Enum";
            }
            return false;
        }

        /// <summary>Checks whether a metadata element carries System.Runtime.CompilerServices.CompilerGeneratedAttribute.</summary>
        /// <param name="reader">Metadata reader.</param>
        /// <param name="attributes">Custom attribute handle collection.</param>
        /// <returns>True if marked compiler-generated.</returns>
        private static bool HasCompilerGeneratedAttribute(MetadataReader reader, CustomAttributeHandleCollection attributes)
        {
            foreach (CustomAttributeHandle ah in attributes)
            {
                CustomAttribute ca = reader.GetCustomAttribute(ah);
                if (ca.Constructor.Kind == HandleKind.MemberReference)
                {
                    MemberReference mr = reader.GetMemberReference((MemberReferenceHandle)ca.Constructor);
                    if (mr.Parent.Kind == HandleKind.TypeReference)
                    {
                        TypeReference tr = reader.GetTypeReference((TypeReferenceHandle)mr.Parent);
                        if (reader.GetString(tr.Name) == "CompilerGeneratedAttribute")
                        {
                            return true;
                        }
                    }
                }
                else if (ca.Constructor.Kind == HandleKind.MethodDefinition)
                {
                    MethodDefinition md = reader.GetMethodDefinition((MethodDefinitionHandle)ca.Constructor);
                    TypeDefinition td = reader.GetTypeDefinition(md.GetDeclaringType());
                    if (reader.GetString(td.Name) == "CompilerGeneratedAttribute")
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        /// <summary>Validates that a member element contains a non-empty summary tag.</summary>
        /// <param name="dllPath">Assembly path for error reporting.</param>
        /// <param name="docId">XML doc member identifier.</param>
        /// <param name="element">Member XML element.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void ValidateSummary(string dllPath, string docId, XElement element, List<string> errors)
        {
            XElement? summary = element.Element("summary");
            if (summary == null || string.IsNullOrWhiteSpace(summary.Value))
            {
                errors.Add($"{Path.GetFileName(dllPath)}: empty <summary> for {docId}");
            }
        }

        /// <summary>Validates that a named param or typeparam element exists with non-empty text.</summary>
        /// <param name="dllPath">Assembly path for error reporting.</param>
        /// <param name="docId">XML doc member identifier.</param>
        /// <param name="element">Member XML element.</param>
        /// <param name="tagName">Tag name (param or typeparam).</param>
        /// <param name="expectedName">Expected name attribute value.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void ValidateNamedChild(string dllPath, string docId, XElement element, string tagName, string expectedName, List<string> errors)
        {
            XElement? match = element.Elements(tagName).FirstOrDefault(e => e.Attribute("name")?.Value == expectedName);
            if (match == null || string.IsNullOrWhiteSpace(match.Value))
            {
                errors.Add($"{Path.GetFileName(dllPath)}: missing <{tagName} name=\"{expectedName}\"> on {docId}");
            }
        }

        /// <summary>Validates that a non-void member contains a non-empty returns tag.</summary>
        /// <param name="dllPath">Assembly path for error reporting.</param>
        /// <param name="docId">XML doc member identifier.</param>
        /// <param name="element">Member XML element.</param>
        /// <param name="errors">Error accumulator list.</param>
        private static void ValidateReturns(string dllPath, string docId, XElement element, List<string> errors)
        {
            XElement? ret = element.Element("returns");
            if (ret == null || string.IsNullOrWhiteSpace(ret.Value))
            {
                errors.Add($"{Path.GetFileName(dllPath)}: missing <returns> on {docId}");
            }
        }
    }
}
