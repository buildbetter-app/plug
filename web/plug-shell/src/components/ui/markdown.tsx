import { memo } from "react";
import ReactMarkdown, { type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { cn } from "../../lib/utils";

const components: Components = {
  a: ({ node: _node, ...props }) => (
    <a {...props} target="_blank" rel="noreferrer noopener" />
  ),
  img: ({ node: _node, alt }) => (
    // Never fetch remote images from user content; show the alt text instead.
    <span className="text-muted-foreground">[image{alt ? ": " + alt : ""}]</span>
  ),
};

/**
 * Safe Markdown (GFM) renderer. Raw HTML is not rendered, links open in a new
 * tab, and remote images are not loaded.
 */
export const Markdown = memo(function Markdown({
  children,
  className,
}: {
  children: string;
  className?: string;
}) {
  return (
    <div className={cn("markdown", className)}>
      <ReactMarkdown remarkPlugins={[remarkGfm]} components={components} skipHtml>
        {children}
      </ReactMarkdown>
    </div>
  );
});
