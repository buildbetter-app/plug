import { memo, useContext, useEffect, useState } from "react";
import { formatHash, parseHash } from "../../route";
import { Workspace } from "../../workspace";
import ReactMarkdown, { defaultUrlTransform, type Components } from "react-markdown";
import remarkGfm from "remark-gfm";
import { cn } from "../../lib/utils";

const graphLink = /^plug:node\/([^\s/]+)$/;
const blobImage = /^plug:blob\/([a-f0-9]{64})$/;
export function BlobImage({ digest, alt }: { digest: string; alt: string }) {
  const client = useContext(Workspace)?.client;
  const [url, setUrl] = useState("");
  useEffect(() => {
    setUrl("");
    if (!client || !/^[a-f0-9]{64}$/.test(digest)) return;
    let active = true;
    let src = "";
    client.download(digest).then(blob => {
      if (!active) return;
      src = URL.createObjectURL(blob);
      setUrl(src);
    }).catch(() => {});
    return () => { active = false; if (src) URL.revokeObjectURL(src); };
  }, [client, digest]);
  return url ? <img src={url} alt={alt} className="my-1 max-h-64 max-w-full rounded-md object-contain" />
    : <span className="text-muted-foreground">{alt || "Image"}</span>;
}

const components: Components = {
  a: ({ node: _node, href, children, ...props }) => {
    const mention = graphLink.exec(href ?? "");
    if (mention) {
      try {
        const id = decodeURIComponent(mention[1]);
        const route = parseHash(location.hash);
        const view = route.view ?? { name: "work", mode: "list" };
        const graphMode = (view.name === "work" || (view.name === "project" && view.tab === "work")) && view.mode === "graph";
        const href = formatHash({ ...route, view, ...(graphMode ? { detail: id } : { node: id }) });
        return <a {...props} href={href}>{children}</a>;
      } catch { return <span>{children}</span>; }
    }
    return <a {...props} href={href} target="_blank" rel="noreferrer noopener">{children}</a>;
  },
  img: ({ src, alt }) => typeof src === "string" && blobImage.test(src)
    ? <BlobImage digest={src.slice(10)} alt={alt ?? ""} /> : (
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
      <ReactMarkdown remarkPlugins={[remarkGfm]} components={components} urlTransform={(url, key) => (key === "src" && blobImage.test(url)) || (key === "href" && graphLink.test(url)) ? url : defaultUrlTransform(url)} skipHtml>
        {children}
      </ReactMarkdown>
    </div>
  );
});
