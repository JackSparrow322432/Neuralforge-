export function Comment({ comment }) {
  return <div dangerouslySetInnerHTML={{ __html: comment.body }} />;
}

export function toast(msg) {
  document.getElementById("toast").innerHTML = msg;
}
