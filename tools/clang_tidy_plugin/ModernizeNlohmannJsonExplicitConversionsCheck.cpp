// SPDX-FileCopyrightText: 2025-2026 Mike Crowe
// SPDX-License-Identifier: MIT

#include "ModernizeNlohmannJsonExplicitConversionsCheck.h"
#include "clang/ASTMatchers/ASTMatchFinder.h"
#include "clang/Lex/Lexer.h"
#include "clang/Tooling/Transformer/SourceCodeBuilders.h"

using namespace clang::ast_matchers;

namespace {
    void replaceAll(std::string &Str, const std::string &From, const std::string &To) {
        assert(!From.empty());

        std::string::size_type StartPos = 0;
        while ((StartPos = Str.find(From, StartPos)) != std::string::npos) {
            Str.replace(StartPos, From.length(), To);
            StartPos += To.length();
        }
    }
}

namespace clang::tidy::modernize {

namespace {
// Match the templated implicit operator ValueType() but not operator value_t().
AST_MATCHER(FunctionDecl, isFunctionTemplateSpecialization) {
  return Node.getTemplatedKind() == FunctionDecl::TK_FunctionTemplateSpecialization;
}
} // namespace

void NlohmannJsonExplicitConversionsCheck::registerMatchers(
    MatchFinder *Finder) {
  auto ExplicitCast = explicitCastExpr().bind("cast");
  auto ParentCast = anyOf(
      hasParent(ExplicitCast),
      hasParent(initListExpr(unless(hasInit(1, expr())),
                             hasParent(ExplicitCast))));
  auto Matcher =
      cxxMemberCallExpr(
          callee(cxxConversionDecl(ofClass(hasName("nlohmann::basic_json")),
                                   isFunctionTemplateSpecialization())
                     .bind("conversionDecl")),
          optionally(expr(isInTemplateInstantiation()).bind("instantiation")),
          optionally(hasParent(implicitCastExpr(
              hasCastKind(CK_UserDefinedConversion),
              anyOf(ParentCast,
                    hasParent(cxxBindTemporaryExpr(ParentCast)))))))
          .bind("conversionCall");
  Finder->addMatcher(Matcher, this);
}

void NlohmannJsonExplicitConversionsCheck::check(
    const MatchFinder::MatchResult &Result) {
  const auto *Decl =
      Result.Nodes.getNodeAs<CXXConversionDecl>("conversionDecl");
  const auto *Call =
      Result.Nodes.getNodeAs<CXXMemberCallExpr>("conversionCall");
  const Expr *Arg = Call->getImplicitObjectArgument();
  const auto *Cast = Result.Nodes.getNodeAs<ExplicitCastExpr>("cast");

  const QualType DestinationType = Decl->getConversionType();

  // Ensure that OneInt{j} keeps the cast.
  if (Cast && !Result.Context->hasSameUnqualifiedType(Cast->getType(),
                                                      DestinationType))
    Cast = nullptr;

  PrintingPolicy Policy = Result.Context->getPrintingPolicy();
  Policy.SuppressUnwrittenScope = true;
  std::string DestinationTypeStr = DestinationType.getAsString(Policy);
  replaceAll(DestinationTypeStr, "std::basic_string<char>", "std::string");

  const SourceLocation DiagLoc =
      Cast ? Cast->getBeginLoc() : Call->getExprLoc();
  if (DiagLoc.isInvalid())
    return;

  // Warn even if the conversion is inside a macro expansion, but we
  // can't fix it in that case.
  const SourceManager &SM = *Result.SourceManager;
  const LangOptions &LangOpts = Result.Context->getLangOpts();
  const SourceRange ExprRange = Call->getSourceRange();
  const SourceRange ReplaceRange = Cast ? Cast->getSourceRange() : ExprRange;

  // If we're parsing a template definition then we might be able to
  // fix the conversion if it wasn't dependent on a template
  // parameter. If we did that, then we'll have stored it in
  // AlreadySeen.
  //
  // We'll match again later during each instantiation. If the fix was
  // already applied then we don't want to warn. If it wasn't then either
  // the destination type or the object being converted depends on a
  // template parameter. We can't tell which, and a fix that's correct for
  // this instantiation may be wrong for others, so just warn so that the
  // location can be fixed by hand.
  //
  if (Result.Nodes.getNodeAs<Expr>("instantiation")) {
    if (!AlreadySeen.contains(DiagLoc))
      diag(DiagLoc, "implicit nlohmann::json conversion that depends on a template parameter should be explicit");
    return;
  }

  // If the object is a (possibly parenthesised) dereference, then use
  // the dereferenced operand with -> rather than the whole expression
  // with '.'.
  const Expr *DerefOperand = nullptr;
  const Expr *StrippedArg = Arg->IgnoreParenImpCasts();
  if (const auto *Op = llvm::dyn_cast<UnaryOperator>(StrippedArg);
      Op && Op->getOpcode() == UO_Deref)
    DerefOperand = Op->getSubExpr();
  else if (const auto *Op = llvm::dyn_cast<CXXOperatorCallExpr>(StrippedArg);
           Op && Op->getOperator() == OO_Star && Op->getNumArgs() == 1)
    DerefOperand = Op->getArg(0);

  // The loop variable of a range-based for loop is initialised by
  // dereferencing a compiler-generated iterator variable. That has no
  // source text of its own, and there's nowhere to put the get<>() call.
  bool IsRangeForIterator = false;
  if (DerefOperand) {
    if (const auto *Ref =
            llvm::dyn_cast<DeclRefExpr>(DerefOperand->IgnoreParenImpCasts()))
      IsRangeForIterator = Ref->getDecl()->isImplicit();
  }

  bool CanFix = ExprRange.isValid() && ReplaceRange.isValid() &&
                !IsRangeForIterator &&
                !(Cast && SM.isMacroBodyExpansion(Cast->getBeginLoc()));

  CharSourceRange FileExprRange;
  CharSourceRange FileReplaceRange;

  if (CanFix) {
    FileExprRange = Lexer::makeFileCharRange(
        CharSourceRange::getTokenRange(ExprRange), SM, LangOpts);
    FileReplaceRange = Lexer::makeFileCharRange(
        CharSourceRange::getTokenRange(ReplaceRange), SM, LangOpts);
    CanFix = FileExprRange.isValid() && FileReplaceRange.isValid();
  }

  if (!CanFix) {
    diag(DiagLoc, "implicit nlohmann::json conversion to %0 should be explicit")
        << DestinationTypeStr;
    AlreadySeen.insert(DiagLoc);
    return;
  }

  std::string SourceText =
      clang::Lexer::getSourceText(FileExprRange, SM, LangOpts).str();

  // The object (or dereferenced operand) may be an expression that binds
  // less tightly than . or -> (such as **p, a + b or cond ? a : b).
  // needParensBeforeDotOrArrow doesn't consider C-style casts, new
  // expressions or conditional operators, so check for those too.
  const auto NeedsParens = [](const Expr &E) {
    return tooling::needParensBeforeDotOrArrow(E) ||
           llvm::isa<CStyleCastExpr, CXXNewExpr, AbstractConditionalOperator>(
               tooling::reallyIgnoreImplicit(E));
  };

  if (DerefOperand) {
    const CharSourceRange OperandRange = Lexer::makeFileCharRange(
        CharSourceRange::getTokenRange(DerefOperand->getSourceRange()), SM,
        LangOpts);
    if (OperandRange.isValid()) {
      SourceText =
          clang::Lexer::getSourceText(OperandRange, SM, LangOpts).str();
      if (NeedsParens(*DerefOperand))
        SourceText = "(" + SourceText + ")";
    } else {
      DerefOperand = nullptr;
    }
  }

  if (!DerefOperand && NeedsParens(*Arg))
    SourceText = "(" + SourceText + ")";

  const std::string ReplacementText =
      (llvm::Twine(SourceText) + (DerefOperand != nullptr ? "->" : ".") + "get<" +
       DestinationTypeStr + ">()")
          .str();
  diag(DiagLoc, "implicit nlohmann::json conversion to %0 should be explicit")
      << DestinationTypeStr
      << FixItHint::CreateReplacement(FileReplaceRange, ReplacementText);

  AlreadySeen.insert(DiagLoc);
}

} // namespace clang::tidy::modernize
